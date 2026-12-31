package com.enn3developer.enderlock.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/**
 * Constants and bounds-checked wire codecs for the EnderLock Post-Quantum v1 protocol.
 *
 * <p>
 * Suite: {@code ML-DSA-87} (persistent server identity) + ephemeral hybrid {@code ML-KEM-1024 + X448} (key exchange)
 * + {@code HKDF-SHA-512} (key derivation) + {@code AES-256-GCM} (record-layer AEAD).
 */
public final class PqcProtocol {

    /** Wire protocol version byte embedded in every handshake payload and transcript. */
    public static final byte PROTOCOL_VERSION = 1;

    /** Prefix placed in {@code S01PacketEncryptionRequest}'s 20-char {@code serverId} field. */
    public static final String SERVER_ID_PREFIX = "ELPQ1:";

    /** Marker sent by online-mode servers (Mojang session auth required, bound to PQC secret). */
    public static final String SERVER_ID_ONLINE = SERVER_ID_PREFIX + "O";

    /** Marker sent by offline-mode servers (Mojang session auth skipped). */
    public static final String SERVER_ID_OFFLINE = SERVER_ID_PREFIX + "F";

    public static final String IDENTITY_ALGORITHM = "ML-DSA-87";
    public static final String KEM_ALGORITHM = "ML-KEM-1024";
    public static final String ECDH_ALGORITHM = "X448";
    public static final String KDF_ALGORITHM = "HKDF-SHA512";

    public static final int SERVER_NONCE_BYTES = 32;
    public static final int AES_KEY_BYTES = 32;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;
    public static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8;
    public static final int CONFIRM_TAG_BYTES = 32;
    public static final int MOJANG_SECRET_BYTES = 32;

    /** Hard bounds for each wire blob so malformed packets fail fast without large allocations. */
    public static final int MAX_SERVER_PAYLOAD_BYTES = 16_384;
    public static final int MAX_CLIENT_PAYLOAD_BYTES = 4_096;
    private static final int MAX_IDENTITY_KEY_BYTES = 4_096;
    private static final int MAX_KEM_KEY_BYTES = 2_048;
    private static final int MAX_X448_KEY_BYTES = 256;
    private static final int MAX_SIGNATURE_BYTES = 6_144;
    private static final int MAX_KEM_CIPHERTEXT_BYTES = 2_048;

    static final byte[] SIG_DOMAIN_SEPARATOR = "EnderLock-PQ-v1-ServerKeyExchange".getBytes(StandardCharsets.US_ASCII);
    static final byte[] TRANSCRIPT_DOMAIN_SEPARATOR = "EnderLock-PQ-v1-Transcript".getBytes(StandardCharsets.US_ASCII);
    static final byte[] INFO_C2S_KEY = "EnderLock-PQ-v1 c2s key".getBytes(StandardCharsets.US_ASCII);
    static final byte[] INFO_C2S_IV = "EnderLock-PQ-v1 c2s iv".getBytes(StandardCharsets.US_ASCII);
    static final byte[] INFO_S2C_KEY = "EnderLock-PQ-v1 s2c key".getBytes(StandardCharsets.US_ASCII);
    static final byte[] INFO_S2C_IV = "EnderLock-PQ-v1 s2c iv".getBytes(StandardCharsets.US_ASCII);
    static final byte[] INFO_CLIENT_CONFIRM = "EnderLock-PQ-v1 client confirm".getBytes(StandardCharsets.US_ASCII);
    static final byte[] INFO_MOJANG_SECRET = "EnderLock-PQ-v1 mojang secret".getBytes(StandardCharsets.US_ASCII);

    private PqcProtocol() {}

    public static boolean isPqcServerId(String serverId) {
        return SERVER_ID_ONLINE.equals(serverId) || SERVER_ID_OFFLINE.equals(serverId);
    }

    public static boolean isOnlineServerId(String serverId) throws GeneralSecurityException {
        if (SERVER_ID_ONLINE.equals(serverId)) {
            return true;
        }
        if (SERVER_ID_OFFLINE.equals(serverId)) {
            return false;
        }
        throw new GeneralSecurityException("Unsupported EnderLock serverId marker: " + serverId);
    }

    public record ServerHelloPayload(byte[] identityPublicKey, byte[] kemPublicKey, byte[] x448PublicKey,
        byte[] signature) {}

    public record ClientKeyExchangePayload(byte[] kemCiphertext, byte[] x448PublicKey) {}

    public static byte[] encodeServerHello(ServerHelloPayload payload) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(9_216);
        DataOutputStream out = new DataOutputStream(baos);
        out.writeByte(PROTOCOL_VERSION);
        writeChunk(out, payload.identityPublicKey(), MAX_IDENTITY_KEY_BYTES);
        writeChunk(out, payload.kemPublicKey(), MAX_KEM_KEY_BYTES);
        writeChunk(out, payload.x448PublicKey(), MAX_X448_KEY_BYTES);
        writeChunk(out, payload.signature(), MAX_SIGNATURE_BYTES);
        out.flush();
        byte[] encoded = baos.toByteArray();
        if (encoded.length > MAX_SERVER_PAYLOAD_BYTES) {
            throw new IOException("Encoded server hello exceeds maximum length: " + encoded.length);
        }
        return encoded;
    }

    public static ServerHelloPayload decodeServerHello(byte[] raw) throws GeneralSecurityException {
        if (raw == null || raw.length == 0 || raw.length > MAX_SERVER_PAYLOAD_BYTES) {
            throw new GeneralSecurityException("Invalid server hello length");
        }
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(raw));
            byte version = in.readByte();
            if (version != PROTOCOL_VERSION) {
                throw new GeneralSecurityException("Unsupported EnderLock protocol version: " + (version & 0xFF));
            }
            byte[] identityPub = readChunk(in, MAX_IDENTITY_KEY_BYTES, "identity public key");
            byte[] kemPub = readChunk(in, MAX_KEM_KEY_BYTES, "ML-KEM public key");
            byte[] x448Pub = readChunk(in, MAX_X448_KEY_BYTES, "X448 public key");
            byte[] signature = readChunk(in, MAX_SIGNATURE_BYTES, "ML-DSA signature");
            if (in.read() != -1) {
                throw new GeneralSecurityException("Trailing bytes in server hello payload");
            }
            return new ServerHelloPayload(identityPub, kemPub, x448Pub, signature);
        } catch (IOException e) {
            throw new GeneralSecurityException("Malformed server hello payload", e);
        }
    }

    public static byte[] encodeClientKeyExchange(ClientKeyExchangePayload payload) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(2_048);
        DataOutputStream out = new DataOutputStream(baos);
        out.writeByte(PROTOCOL_VERSION);
        writeChunk(out, payload.kemCiphertext(), MAX_KEM_CIPHERTEXT_BYTES);
        writeChunk(out, payload.x448PublicKey(), MAX_X448_KEY_BYTES);
        out.flush();
        byte[] encoded = baos.toByteArray();
        if (encoded.length > MAX_CLIENT_PAYLOAD_BYTES) {
            throw new IOException("Encoded client key exchange exceeds maximum length: " + encoded.length);
        }
        return encoded;
    }

    public static ClientKeyExchangePayload decodeClientKeyExchange(byte[] raw) throws GeneralSecurityException {
        if (raw == null || raw.length == 0 || raw.length > MAX_CLIENT_PAYLOAD_BYTES) {
            throw new GeneralSecurityException("Invalid client key exchange length");
        }
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(raw));
            byte version = in.readByte();
            if (version != PROTOCOL_VERSION) {
                throw new GeneralSecurityException("Unsupported EnderLock protocol version: " + (version & 0xFF));
            }
            byte[] kemCiphertext = readChunk(in, MAX_KEM_CIPHERTEXT_BYTES, "ML-KEM ciphertext");
            byte[] x448Pub = readChunk(in, MAX_X448_KEY_BYTES, "X448 public key");
            if (in.read() != -1) {
                throw new GeneralSecurityException("Trailing bytes in client key exchange payload");
            }
            return new ClientKeyExchangePayload(kemCiphertext, x448Pub);
        } catch (IOException e) {
            throw new GeneralSecurityException("Malformed client key exchange payload", e);
        }
    }

    private static void writeChunk(DataOutputStream out, byte[] data, int maxLen) throws IOException {
        if (data == null || data.length == 0 || data.length > maxLen) {
            throw new IOException("Invalid chunk length: " + (data == null ? -1 : data.length));
        }
        out.writeShort(data.length);
        out.write(data);
    }

    private static byte[] readChunk(DataInputStream in, int maxLen, String label)
        throws IOException, GeneralSecurityException {
        int len = in.readUnsignedShort();
        if (len == 0 || len > maxLen) {
            throw new GeneralSecurityException("Invalid " + label + " length: " + len);
        }
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }
}
