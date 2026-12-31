package com.enn3developer.enderlock.crypto;

import java.nio.ByteBuffer;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.MessageToByteEncoder;

/**
 * TLS-1.3-style {@code AES-256-GCM} AEAD record encoder.
 *
 * <p>
 * Wire format per record: {@code [4-byte big-endian recordLen][ciphertext || 16-byte GCM tag]}, where
 * {@code recordLen = plaintextLen + 16}. Oversized outbound buffers are transparently split into
 * {@link #MAX_PLAINTEXT_CHUNK}-byte records. Each record uses a unique deterministic 96-bit nonce
 * ({@code ivBase XOR seqNum}) and binds {@code seqNum || recordLen} as AAD to prevent replay, reordering, truncation,
 * and length spoofing.
 */
public final class AeadRecordEncoder extends MessageToByteEncoder<ByteBuf> {

    public static final int MAX_PLAINTEXT_CHUNK = 16_384;
    /** Hard invocation limit per NIST SP 800-38D (2^32 records = 64 TiB at max chunk size). */
    public static final long MAX_RECORDS = 1L << 32;

    private final SecretKey key;
    private final byte[] ivBase;
    private final Cipher cipher;
    private long sequenceNumber;
    private boolean failed;

    public AeadRecordEncoder(SecretKey key, byte[] ivBase) {
        if (ivBase == null || ivBase.length != PqcProtocol.GCM_IV_BYTES) {
            throw new IllegalArgumentException("GCM IV base must be " + PqcProtocol.GCM_IV_BYTES + " bytes");
        }
        this.key = key;
        this.ivBase = ivBase.clone();
        try {
            this.cipher = Cipher.getInstance("AES/GCM/NoPadding");
        } catch (Exception e) {
            throw new IllegalStateException("JVM without AES/GCM/NoPadding", e);
        }
    }

    @Override
    protected void encode(ChannelHandlerContext ctx, ByteBuf msg, ByteBuf out) throws Exception {
        if (failed) {
            msg.skipBytes(msg.readableBytes());
            throw new IllegalStateException("AEAD encoder is in a failed state");
        }
        int totalReadable = msg.readableBytes();
        if (totalReadable == 0) {
            return;
        }

        while (msg.isReadable()) {
            if (sequenceNumber >= MAX_RECORDS) {
                failed = true;
                ctx.close();
                throw new IllegalStateException("AEAD record sequence limit reached; closing session");
            }

            int chunkLen = Math.min(msg.readableBytes(), MAX_PLAINTEXT_CHUNK);
            byte[] plaintext = new byte[chunkLen];
            msg.readBytes(plaintext);

            int recordLen = chunkLen + PqcProtocol.GCM_TAG_BYTES;
            byte[] nonce = computeNonce(ivBase, sequenceNumber);
            byte[] aad = buildAad(sequenceNumber, recordLen);

            byte[] ciphertext;
            try {
                cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(PqcProtocol.GCM_TAG_BITS, nonce));
                cipher.updateAAD(aad);
                ciphertext = cipher.doFinal(plaintext);
            } catch (Exception e) {
                failed = true;
                ctx.close();
                throw e;
            }

            if (ciphertext.length != recordLen) {
                failed = true;
                ctx.close();
                throw new IllegalStateException("Unexpected GCM ciphertext length: " + ciphertext.length);
            }

            out.ensureWritable(4 + recordLen);
            out.writeInt(recordLen);
            out.writeBytes(ciphertext);
            sequenceNumber++;
        }
    }

    static byte[] computeNonce(byte[] ivBase, long seqNum) {
        byte[] nonce = ivBase.clone();
        for (int i = 0; i < 8; i++) {
            nonce[4 + i] ^= (byte) (seqNum >>> (56 - (i * 8)));
        }
        return nonce;
    }

    static byte[] buildAad(long seqNum, int recordLen) {
        return ByteBuffer.allocate(12)
            .putLong(seqNum)
            .putInt(recordLen)
            .array();
    }
}
