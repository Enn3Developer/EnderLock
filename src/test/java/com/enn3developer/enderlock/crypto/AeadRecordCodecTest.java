package com.enn3developer.enderlock.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;

import net.minecraft.util.MessageDeserializer2;
import net.minecraft.util.MessageSerializer2;

import org.junit.jupiter.api.Test;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.CorruptedFrameException;
import io.netty.handler.codec.DecoderException;

class AeadRecordCodecTest {

    private static PqcSessionKeys createSessionKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
        kpg.initialize(NamedParameterSpec.ML_DSA_87, new SecureRandom());
        KeyPair id = kpg.generateKeyPair();
        PqcHandshake.ServerSession server = PqcHandshake.ServerSession.create(id, false);
        PqcHandshake.ClientResponse response = PqcHandshake.ClientSession
            .verifyServerHello(server.getServerId(), server.getServerHelloBlob(), server.getServerNonce())
            .finish();
        return server.complete(response.clientPayloadBytes(), response.clientConfirmTag());
    }

    @Test
    void roundTripFragmentedAndOversizedPayloads() throws Exception {
        PqcSessionKeys keys = createSessionKeys();
        EmbeddedChannel clientOut = new EmbeddedChannel(
            new AeadRecordEncoder(keys.clientToServerKey(), keys.clientToServerIvBase()));
        EmbeddedChannel serverIn = new EmbeddedChannel(
            new AeadRecordDecoder(keys.clientToServerKey(), keys.clientToServerIvBase()));

        // 70 KB payload forces splitting into 5 independent 16 KB AEAD records.
        byte[] payload = new byte[70_000];
        new SecureRandom().nextBytes(payload);

        assertTrue(clientOut.writeOutbound(Unpooled.wrappedBuffer(payload)));
        ByteBuf wire = Unpooled.buffer();
        ByteBuf chunk;
        while ((chunk = (ByteBuf) clientOut.readOutbound()) != null) {
            wire.writeBytes(chunk);
            chunk.release();
        }

        // Feed the wire stream in small fragmented slices (137 bytes each) to simulate TCP fragmentation.
        while (wire.isReadable()) {
            int sliceLen = Math.min(137, wire.readableBytes());
            serverIn.writeInbound(wire.readBytes(sliceLen));
        }
        wire.release();

        ByteBuf reassembled = Unpooled.buffer(payload.length);
        ByteBuf decoded;
        while ((decoded = (ByteBuf) serverIn.readInbound()) != null) {
            reassembled.writeBytes(decoded);
            decoded.release();
        }

        byte[] actual = new byte[reassembled.readableBytes()];
        reassembled.readBytes(actual);
        reassembled.release();

        assertArrayEquals(payload, actual);
        clientOut.finish();
        serverIn.finish();
    }

    @Test
    void tamperedCiphertextOrReplayedOrReorderedRecordsFailClosed() throws Exception {
        PqcSessionKeys keys = createSessionKeys();
        EmbeddedChannel enc = new EmbeddedChannel(
            new AeadRecordEncoder(keys.clientToServerKey(), keys.clientToServerIvBase()));

        assertTrue(enc.writeOutbound(Unpooled.wrappedBuffer("packet-0".getBytes())));
        ByteBuf rec0 = (ByteBuf) enc.readOutbound();
        assertTrue(enc.writeOutbound(Unpooled.wrappedBuffer("packet-1".getBytes())));
        ByteBuf rec1 = (ByteBuf) enc.readOutbound();

        // 1. Bit flip inside ciphertext/tag fails GCM authentication and closes channel.
        EmbeddedChannel decTampered = new EmbeddedChannel(
            new AeadRecordDecoder(keys.clientToServerKey(), keys.clientToServerIvBase()));
        ByteBuf tampered = rec0.copy();
        tampered.setByte(5, tampered.getByte(5) ^ 0x01);
        assertThrows(DecoderException.class, () -> decTampered.writeInbound(tampered));
        assertFalse(decTampered.isOpen(), "Channel must close immediately on AEAD tag failure");

        // 2. Reordering (sending rec1 before rec0) fails AAD/nonce sequence check.
        EmbeddedChannel decReordered = new EmbeddedChannel(
            new AeadRecordDecoder(keys.clientToServerKey(), keys.clientToServerIvBase()));
        assertThrows(DecoderException.class, () -> decReordered.writeInbound(rec1.copy()));

        // 3. Replay (sending rec0 twice) fails on the second record.
        EmbeddedChannel decReplay = new EmbeddedChannel(
            new AeadRecordDecoder(keys.clientToServerKey(), keys.clientToServerIvBase()));
        assertTrue(decReplay.writeInbound(rec0.copy()));
        ByteBuf out0 = (ByteBuf) decReplay.readInbound();
        assertEquals("packet-0", new String(readAll(out0)));
        assertThrows(DecoderException.class, () -> decReplay.writeInbound(rec0.copy()));

        // 4. Reflection attack (sending C->S record into S->C decoder) fails.
        EmbeddedChannel decReflected = new EmbeddedChannel(
            new AeadRecordDecoder(keys.serverToClientKey(), keys.serverToClientIvBase()));
        assertThrows(DecoderException.class, () -> decReflected.writeInbound(rec0.copy()));

        rec0.release();
        rec1.release();
        enc.finish();
    }

    @Test
    void invalidRecordLengthsAreRejectedImmediately() throws Exception {
        PqcSessionKeys keys = createSessionKeys();

        EmbeddedChannel decTooSmall = new EmbeddedChannel(
            new AeadRecordDecoder(keys.clientToServerKey(), keys.clientToServerIvBase()));
        ByteBuf small = Unpooled.buffer(4);
        small.writeInt(PqcProtocol.GCM_TAG_BYTES); // missing plaintext byte
        assertThrows(CorruptedFrameException.class, () -> decTooSmall.writeInbound(small));

        EmbeddedChannel decTooLarge = new EmbeddedChannel(
            new AeadRecordDecoder(keys.clientToServerKey(), keys.clientToServerIvBase()));
        ByteBuf huge = Unpooled.buffer(4);
        huge.writeInt(AeadRecordDecoder.MAX_RECORD_LEN + 1);
        assertThrows(CorruptedFrameException.class, () -> decTooLarge.writeInbound(huge));
        assertFalse(decTooLarge.isOpen(), "Channel must close immediately on invalid record length");
    }

    @Test
    void bidirectionalMinecraftVarInt21PipelineIntegration() throws Exception {
        PqcSessionKeys keys = createSessionKeys();

        // Mirror exact Netty pipeline ordering installed by AeadChannelSupport:
        // Outbound: prepender (MessageSerializer2) -> encrypt (AeadRecordEncoder)
        // Inbound: decrypt (AeadRecordDecoder) -> splitter (MessageDeserializer2)
        EmbeddedChannel client = new EmbeddedChannel(
            new AeadRecordDecoder(keys.serverToClientKey(), keys.serverToClientIvBase()),
            new MessageDeserializer2(),
            new AeadRecordEncoder(keys.clientToServerKey(), keys.clientToServerIvBase()),
            new MessageSerializer2());
        EmbeddedChannel server = new EmbeddedChannel(
            new AeadRecordDecoder(keys.clientToServerKey(), keys.clientToServerIvBase()),
            new MessageDeserializer2(),
            new AeadRecordEncoder(keys.serverToClientKey(), keys.serverToClientIvBase()),
            new MessageSerializer2());

        SecureRandom rng = new SecureRandom();
        byte[][] frames = new byte[][] { new byte[1], new byte[512], new byte[16_384], new byte[110_000] };
        for (byte[] f : frames) {
            rng.nextBytes(f);
        }

        // Client -> Server across VarInt21 + AEAD + arbitrary TCP fragmentation.
        for (byte[] frame : frames) {
            assertTrue(client.writeOutbound(Unpooled.wrappedBuffer(frame)));
        }
        transferFragmented(client, server, 97);
        for (byte[] expected : frames) {
            ByteBuf received = (ByteBuf) server.readInbound();
            assertArrayEquals(expected, readAll(received));
        }

        // Server -> Client in reverse direction using independent S2C key/IV.
        for (byte[] frame : frames) {
            assertTrue(server.writeOutbound(Unpooled.wrappedBuffer(frame)));
        }
        transferFragmented(server, client, 251);
        for (byte[] expected : frames) {
            ByteBuf received = (ByteBuf) client.readInbound();
            assertArrayEquals(expected, readAll(received));
        }

        client.finish();
        server.finish();
    }

    private static void transferFragmented(EmbeddedChannel from, EmbeddedChannel to, int chunkSize) {
        ByteBuf wire = Unpooled.buffer();
        ByteBuf out;
        while ((out = (ByteBuf) from.readOutbound()) != null) {
            wire.writeBytes(out);
            out.release();
        }
        while (wire.isReadable()) {
            int n = Math.min(chunkSize, wire.readableBytes());
            to.writeInbound(wire.readBytes(n));
        }
        wire.release();
    }

    private static byte[] readAll(ByteBuf buf) {
        byte[] bytes = new byte[buf.readableBytes()];
        buf.readBytes(bytes);
        buf.release();
        return bytes;
    }
}
