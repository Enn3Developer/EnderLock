package com.enn3developer.enderlock.mixins;

import java.util.Arrays;

import net.minecraft.network.login.client.C01PacketEncryptionResponse;

import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;

import com.enn3developer.enderlock.network.PqcEncryptionResponse;

/**
 * Exposes the two raw wire blobs of {@link C01PacketEncryptionResponse} for EnderLock's post-quantum handshake. On the
 * wire, vanilla already encodes and decodes both blobs verbatim without touching RSA.
 */
@Mixin(C01PacketEncryptionResponse.class)
public abstract class MixinC01PacketEncryptionResponse implements PqcEncryptionResponse {

    @Shadow
    private byte[] field_149302_a;

    @Shadow
    private byte[] field_149301_b;

    @Override
    public byte[] enderlock$getClientPayloadBlob() {
        return this.field_149302_a == null ? null : Arrays.copyOf(this.field_149302_a, this.field_149302_a.length);
    }

    @Override
    public byte[] enderlock$getClientConfirmTag() {
        return this.field_149301_b == null ? null : Arrays.copyOf(this.field_149301_b, this.field_149301_b.length);
    }

    @Override
    public void enderlock$setPqcPayload(byte[] clientPayloadBlob, byte[] clientConfirmTag) {
        this.field_149302_a = Arrays.copyOf(clientPayloadBlob, clientPayloadBlob.length);
        this.field_149301_b = Arrays.copyOf(clientConfirmTag, clientConfirmTag.length);
    }
}
