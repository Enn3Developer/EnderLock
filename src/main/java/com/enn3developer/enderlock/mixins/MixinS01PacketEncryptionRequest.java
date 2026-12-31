package com.enn3developer.enderlock.mixins;

import java.io.IOException;
import java.security.PublicKey;
import java.util.Arrays;

import net.minecraft.network.Packet;
import net.minecraft.network.PacketBuffer;
import net.minecraft.network.login.server.S01PacketEncryptionRequest;
import net.minecraft.util.CryptManager;

import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

import com.enn3developer.enderlock.crypto.PqcProtocol;
import com.enn3developer.enderlock.network.PqcEncryptionRequest;

/**
 * Extends {@link S01PacketEncryptionRequest} to serialize and deserialize EnderLock PQC server-hello payloads when
 * {@code serverId} carries an EnderLock PQC marker ({@code ELPQ1:O} or {@code ELPQ1:F}), bypassing vanilla's RSA
 * {@link CryptManager#decodePublicKey(byte[])} parser.
 */
@Mixin(S01PacketEncryptionRequest.class)
public abstract class MixinS01PacketEncryptionRequest extends Packet implements PqcEncryptionRequest {

    @Shadow
    private String field_149612_a;

    @Shadow
    private PublicKey field_149610_b;

    @Shadow
    private byte[] field_149611_c;

    @Unique
    private byte[] enderlock$serverHelloBlob;

    @Inject(method = "readPacketData", at = @At("HEAD"), cancellable = true)
    private void enderlock$readPacketData(PacketBuffer buf, CallbackInfo ci) throws IOException {
        ci.cancel();
        this.field_149612_a = buf.readStringFromBuffer(20);
        byte[] keyOrPayload = Packet.readBlob(buf);
        this.field_149611_c = Packet.readBlob(buf);
        if (PqcProtocol.isPqcServerId(this.field_149612_a)) {
            this.enderlock$serverHelloBlob = keyOrPayload;
            this.field_149610_b = null;
        } else {
            this.enderlock$serverHelloBlob = null;
            this.field_149610_b = CryptManager.decodePublicKey(keyOrPayload);
        }
    }

    @Inject(method = "writePacketData", at = @At("HEAD"), cancellable = true)
    private void enderlock$writePacketData(PacketBuffer buf, CallbackInfo ci) throws IOException {
        if (this.enderlock$serverHelloBlob == null) {
            return;
        }
        ci.cancel();
        buf.writeStringToBuffer(this.field_149612_a);
        Packet.writeBlob(buf, this.enderlock$serverHelloBlob);
        Packet.writeBlob(buf, this.field_149611_c);
    }

    @Override
    public boolean enderlock$isPqc() {
        return this.enderlock$serverHelloBlob != null && PqcProtocol.isPqcServerId(this.field_149612_a);
    }

    @Override
    public String enderlock$getServerId() {
        return this.field_149612_a;
    }

    @Override
    public byte[] enderlock$getServerHelloBlob() {
        return this.enderlock$serverHelloBlob == null ? null
            : Arrays.copyOf(this.enderlock$serverHelloBlob, this.enderlock$serverHelloBlob.length);
    }

    @Override
    public byte[] enderlock$getServerNonce() {
        return this.field_149611_c == null ? null : Arrays.copyOf(this.field_149611_c, this.field_149611_c.length);
    }

    @Override
    public void enderlock$setPqcPayload(String serverId, byte[] serverHelloBlob, byte[] serverNonce) {
        this.field_149612_a = serverId;
        this.field_149610_b = null;
        this.enderlock$serverHelloBlob = Arrays.copyOf(serverHelloBlob, serverHelloBlob.length);
        this.field_149611_c = Arrays.copyOf(serverNonce, serverNonce.length);
    }
}
