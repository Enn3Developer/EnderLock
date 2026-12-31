package com.enn3developer.enderlock.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PqcHandshakeTest {

    private static KeyPair generateMlDsa87() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
        kpg.initialize(NamedParameterSpec.ML_DSA_87, new SecureRandom());
        return kpg.generateKeyPair();
    }

    @Test
    void offlineAndOnlineHandshakesDeriveMatchingKeysAndHashes() throws Exception {
        KeyPair serverIdKey = generateMlDsa87();
        for (boolean onlineMode : new boolean[] { false, true }) {
            PqcHandshake.ServerSession server = PqcHandshake.ServerSession.create(serverIdKey, onlineMode);
            assertEquals(onlineMode, server.isOnlineMode());
            assertEquals(
                onlineMode ? PqcProtocol.SERVER_ID_ONLINE : PqcProtocol.SERVER_ID_OFFLINE,
                server.getServerId());

            byte[] serverHello = server.getServerHelloBlob();
            byte[] serverNonce = server.getServerNonce();
            assertTrue(serverHello.length < Short.MAX_VALUE, "S01 payload must fit in Minecraft 1.7.10 writeBlob");
            assertEquals(PqcProtocol.SERVER_NONCE_BYTES, serverNonce.length);

            PqcHandshake.ClientSession client = PqcHandshake.ClientSession
                .verifyServerHello(server.getServerId(), serverHello, serverNonce);
            assertEquals(onlineMode, client.isOnlineMode());
            assertEquals(
                FingerprintUtil.sha256Fingerprint(
                    serverIdKey.getPublic()
                        .getEncoded()),
                client.getFingerprint());

            PqcHandshake.ClientResponse response = client.finish();
            assertTrue(
                response.clientPayloadBytes().length < Short.MAX_VALUE,
                "C01 payload must fit in Minecraft 1.7.10 writeBlob");

            PqcSessionKeys serverKeys = server.complete(response.clientPayloadBytes(), response.clientConfirmTag());
            PqcSessionKeys clientKeys = response.sessionKeys();

            assertArrayEquals(
                clientKeys.clientToServerKey()
                    .getEncoded(),
                serverKeys.clientToServerKey()
                    .getEncoded());
            assertArrayEquals(clientKeys.clientToServerIvBase(), serverKeys.clientToServerIvBase());
            assertArrayEquals(
                clientKeys.serverToClientKey()
                    .getEncoded(),
                serverKeys.serverToClientKey()
                    .getEncoded());
            assertArrayEquals(clientKeys.serverToClientIvBase(), serverKeys.serverToClientIvBase());
            assertArrayEquals(clientKeys.clientConfirmTag(), serverKeys.clientConfirmTag());
            assertArrayEquals(clientKeys.mojangSessionSecret(), serverKeys.mojangSessionSecret());

            // Directional keys and IVs must be independent.
            assertFalse(
                Arrays.equals(
                    clientKeys.clientToServerKey()
                        .getEncoded(),
                    clientKeys.serverToClientKey()
                        .getEncoded()));
            assertFalse(Arrays.equals(clientKeys.clientToServerIvBase(), clientKeys.serverToClientIvBase()));

            // Online-mode Mojang serverIdHash matches identically on both sides.
            String clientHash = PqcHandshake.computeMojangServerIdHash(
                client.getServerId(),
                clientKeys.mojangSessionSecret(),
                client.getIdentityPublicKeyEncoded());
            String serverHash = PqcHandshake.computeMojangServerIdHash(
                server.getServerId(),
                serverKeys.mojangSessionSecret(),
                server.getIdentityPublicKeyEncoded());
            assertEquals(serverHash, clientHash);
        }
    }

    @Test
    void consecutiveSessionsHaveIndependentEphemeralKeysForPfs() throws Exception {
        KeyPair serverIdKey = generateMlDsa87();
        PqcHandshake.ServerSession s1 = PqcHandshake.ServerSession.create(serverIdKey, false);
        PqcHandshake.ServerSession s2 = PqcHandshake.ServerSession.create(serverIdKey, false);

        PqcHandshake.ClientResponse r1 = PqcHandshake.ClientSession
            .verifyServerHello(s1.getServerId(), s1.getServerHelloBlob(), s1.getServerNonce())
            .finish();
        PqcHandshake.ClientResponse r2 = PqcHandshake.ClientSession
            .verifyServerHello(s2.getServerId(), s2.getServerHelloBlob(), s2.getServerNonce())
            .finish();

        assertFalse(
            Arrays.equals(
                r1.sessionKeys()
                    .clientToServerKey()
                    .getEncoded(),
                r2.sessionKeys()
                    .clientToServerKey()
                    .getEncoded()));
    }

    @Test
    void tamperingWithServerIdNonceOrSignatureIsRejected() throws Exception {
        KeyPair serverIdKey = generateMlDsa87();
        PqcHandshake.ServerSession server = PqcHandshake.ServerSession.create(serverIdKey, true);
        byte[] hello = server.getServerHelloBlob();
        byte[] nonce = server.getServerNonce();

        // Flipping online <-> offline marker breaks signature verification.
        assertThrows(
            GeneralSecurityException.class,
            () -> PqcHandshake.ClientSession.verifyServerHello(PqcProtocol.SERVER_ID_OFFLINE, hello, nonce));

        // Flipping a bit in serverNonce breaks signature verification.
        byte[] badNonce = nonce.clone();
        badNonce[0] ^= 0x01;
        assertThrows(
            GeneralSecurityException.class,
            () -> PqcHandshake.ClientSession.verifyServerHello(server.getServerId(), hello, badNonce));

        // Flipping a bit in the signed payload breaks signature verification.
        byte[] badHello = hello.clone();
        badHello[badHello.length - 1] ^= 0x01;
        assertThrows(
            GeneralSecurityException.class,
            () -> PqcHandshake.ClientSession.verifyServerHello(server.getServerId(), badHello, nonce));
    }

    @Test
    void tamperingWithClientResponseOrConfirmTagIsRejected() throws Exception {
        KeyPair serverIdKey = generateMlDsa87();
        PqcHandshake.ServerSession server1 = PqcHandshake.ServerSession.create(serverIdKey, false);
        PqcHandshake.ClientResponse r1 = PqcHandshake.ClientSession
            .verifyServerHello(server1.getServerId(), server1.getServerHelloBlob(), server1.getServerNonce())
            .finish();

        byte[] badTag = r1.clientConfirmTag()
            .clone();
        badTag[0] ^= 0x40;
        assertThrows(GeneralSecurityException.class, () -> server1.complete(r1.clientPayloadBytes(), badTag));

        // Session must be single-use even after failure.
        assertThrows(
            GeneralSecurityException.class,
            () -> server1.complete(r1.clientPayloadBytes(), r1.clientConfirmTag()));

        // Tampering with ML-KEM ciphertext must cause confirmation tag mismatch on server.
        PqcHandshake.ServerSession server2 = PqcHandshake.ServerSession.create(serverIdKey, false);
        PqcHandshake.ClientResponse r2 = PqcHandshake.ClientSession
            .verifyServerHello(server2.getServerId(), server2.getServerHelloBlob(), server2.getServerNonce())
            .finish();
        byte[] badPayload = r2.clientPayloadBytes()
            .clone();
        badPayload[10] ^= 0x20;
        assertThrows(GeneralSecurityException.class, () -> server2.complete(badPayload, r2.clientConfirmTag()));
    }

    @Test
    void weakerMlDsaParameterSetIsRejected() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
        kpg.initialize(NamedParameterSpec.ML_DSA_44, new SecureRandom());
        KeyPair weakKey = kpg.generateKeyPair();

        assertThrows(GeneralSecurityException.class, () -> PqcHandshake.ServerSession.create(weakKey, false));
    }

    @Test
    void x448LowOrderAllZeroKeyAndX25519DowngradeAreRejected() throws Exception {
        KeyPair serverIdKey = generateMlDsa87();
        PqcHandshake.ServerSession server1 = PqcHandshake.ServerSession.create(serverIdKey, false);
        PqcHandshake.ClientResponse valid = PqcHandshake.ClientSession
            .verifyServerHello(server1.getServerId(), server1.getServerHelloBlob(), server1.getServerNonce())
            .finish();
        PqcProtocol.ClientKeyExchangePayload parsed = PqcProtocol.decodeClientKeyExchange(valid.clientPayloadBytes());

        // Low-order X448 point u = 0 produces an all-zero shared secret (RFC 7748 Section 6.2) -> must reject.
        PublicKey zeroX448 = KeyFactory.getInstance("XDH")
            .generatePublic(new XECPublicKeySpec(NamedParameterSpec.X448, BigInteger.ZERO));
        byte[] lowOrderPayload = PqcProtocol.encodeClientKeyExchange(
            new PqcProtocol.ClientKeyExchangePayload(parsed.kemCiphertext(), zeroX448.getEncoded()));
        assertThrows(GeneralSecurityException.class, () -> server1.complete(lowOrderPayload, valid.clientConfirmTag()));

        // Deprecated X25519 key substituted for X448 -> must reject by strict NamedParameterSpec check.
        PqcHandshake.ServerSession server2 = PqcHandshake.ServerSession.create(serverIdKey, false);
        KeyPairGenerator x25519Gen = KeyPairGenerator.getInstance("XDH");
        x25519Gen.initialize(NamedParameterSpec.X25519, new SecureRandom());
        byte[] x25519Pub = x25519Gen.generateKeyPair()
            .getPublic()
            .getEncoded();
        byte[] x25519Payload = PqcProtocol
            .encodeClientKeyExchange(new PqcProtocol.ClientKeyExchangePayload(parsed.kemCiphertext(), x25519Pub));
        assertThrows(GeneralSecurityException.class, () -> server2.complete(x25519Payload, valid.clientConfirmTag()));
    }

    @Test
    void malformedVersionAndTrailingBytesAreRejected() throws Exception {
        KeyPair serverIdKey = generateMlDsa87();
        PqcHandshake.ServerSession server = PqcHandshake.ServerSession.create(serverIdKey, false);
        byte[] hello = server.getServerHelloBlob();

        // Wrong protocol version byte.
        byte[] wrongVersion = hello.clone();
        wrongVersion[0] = 2;
        assertThrows(GeneralSecurityException.class, () -> PqcProtocol.decodeServerHello(wrongVersion));

        // Trailing garbage byte.
        byte[] withTrailing = Arrays.copyOf(hello, hello.length + 1);
        assertThrows(GeneralSecurityException.class, () -> PqcProtocol.decodeServerHello(withTrailing));

        // Truncated payload.
        byte[] truncated = Arrays.copyOf(hello, hello.length / 2);
        assertThrows(GeneralSecurityException.class, () -> PqcProtocol.decodeServerHello(truncated));
    }

    @Test
    void serverKeyManagerPersistsReloadsAndDetectsMismatch(@TempDir Path tempDir) throws Exception {
        KeyPair created = ServerKeyManager.loadOrCreate(tempDir.toFile());
        KeyPair reloaded = ServerKeyManager.loadOrCreate(tempDir.toFile());

        assertArrayEquals(
            created.getPublic()
                .getEncoded(),
            reloaded.getPublic()
                .getEncoded());
        assertEquals(
            FingerprintUtil.sha256Fingerprint(
                created.getPublic()
                    .getEncoded()),
            FingerprintUtil.sha256Fingerprint(
                reloaded.getPublic()
                    .getEncoded()));
        assertTrue(Files.isRegularFile(tempDir.resolve("server_fingerprint.txt")));

        // Swapping in a different public key must fail consistency self-test.
        KeyPair other = generateMlDsa87();
        assertNotEquals(
            FingerprintUtil.sha256Fingerprint(
                created.getPublic()
                    .getEncoded()),
            FingerprintUtil.sha256Fingerprint(
                other.getPublic()
                    .getEncoded()));
        Files.write(
            tempDir.resolve("server_key_mldsa87.pub.der"),
            other.getPublic()
                .getEncoded());
        assertThrows(GeneralSecurityException.class, () -> ServerKeyManager.loadOrCreate(tempDir.toFile()));
    }
}
