package com.enn3developer.enderlock.crypto;

import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.ByteToMessageDecoder;
import io.netty.handler.codec.CorruptedFrameException;
import io.netty.handler.codec.DecoderException;

/**
 * TLS-1.3-style {@code AES-256-GCM} AEAD record decoder paired with {@link AeadRecordEncoder}.
 *
 * <p>
 * Fail-closed: any out-of-range length header, sequence overflow, or GCM authentication tag failure throws an
 * exception that causes Netty / {@code NetworkManager} to immediately close the channel.
 */
public final class AeadRecordDecoder extends ByteToMessageDecoder {

    public static final int MIN_RECORD_LEN = PqcProtocol.GCM_TAG_BYTES + 1;
    public static final int MAX_RECORD_LEN = AeadRecordEncoder.MAX_PLAINTEXT_CHUNK + PqcProtocol.GCM_TAG_BYTES;

    private final SecretKey key;
    private final byte[] ivBase;
    private final Cipher cipher;
    private long sequenceNumber;
    private boolean failed;

    public AeadRecordDecoder(SecretKey key, byte[] ivBase) {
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
    protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) throws Exception {
        if (failed) {
            in.skipBytes(in.readableBytes());
            return;
        }
        if (in.readableBytes() < 4) {
            return;
        }

        in.markReaderIndex();
        int recordLen = in.readInt();
        if (recordLen < MIN_RECORD_LEN || recordLen > MAX_RECORD_LEN) {
            failed = true;
            in.skipBytes(in.readableBytes());
            ctx.close();
            throw new CorruptedFrameException("Invalid EnderLock AEAD record length: " + recordLen);
        }

        if (in.readableBytes() < recordLen) {
            in.resetReaderIndex();
            return;
        }

        if (sequenceNumber >= AeadRecordEncoder.MAX_RECORDS) {
            failed = true;
            in.skipBytes(in.readableBytes());
            ctx.close();
            throw new DecoderException("AEAD record sequence limit reached; closing session");
        }

        byte[] ciphertext = new byte[recordLen];
        in.readBytes(ciphertext);

        byte[] nonce = AeadRecordEncoder.computeNonce(ivBase, sequenceNumber);
        byte[] aad = AeadRecordEncoder.buildAad(sequenceNumber, recordLen);

        byte[] plaintext;
        try {
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(PqcProtocol.GCM_TAG_BITS, nonce));
            cipher.updateAAD(aad);
            plaintext = cipher.doFinal(ciphertext);
        } catch (Exception e) {
            failed = true;
            in.skipBytes(in.readableBytes());
            ctx.close();
            throw new DecoderException("EnderLock AEAD authentication failed", e);
        }

        sequenceNumber++;
        ByteBuf decoded = ctx.alloc()
            .heapBuffer(plaintext.length);
        decoded.writeBytes(plaintext);
        out.add(decoded);
    }
}
