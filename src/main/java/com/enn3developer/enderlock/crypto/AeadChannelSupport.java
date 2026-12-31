package com.enn3developer.enderlock.crypto;

import net.minecraft.network.NetworkManager;

import com.enn3developer.enderlock.mixins.NetworkManagerAccessor;

import io.netty.channel.Channel;
import io.netty.channel.ChannelPipeline;

/**
 * Installs the directional {@code AES-256-GCM} record codecs on a Minecraft {@link NetworkManager}'s Netty pipeline.
 */
public final class AeadChannelSupport {

    private AeadChannelSupport() {}

    /**
     * Enables post-quantum derived AES-256-GCM record encryption on {@code manager}.
     *
     * @param isClient {@code true} on the client (encrypts C→S, decrypts S→C); {@code false} on the server.
     */
    public static void enablePqcEncryption(NetworkManager manager, PqcSessionKeys keys, boolean isClient) {
        NetworkManagerAccessor accessor = (NetworkManagerAccessor) (Object) manager;
        Channel channel = accessor.enderlock$getChannel();
        if (channel == null) {
            throw new IllegalStateException("NetworkManager channel is not initialized");
        }
        ChannelPipeline pipeline = channel.pipeline();
        if (pipeline.get("decrypt") != null || pipeline.get("encrypt") != null) {
            throw new IllegalStateException("Encryption is already enabled on this channel");
        }

        AeadRecordDecoder decoder;
        AeadRecordEncoder encoder;
        if (isClient) {
            decoder = new AeadRecordDecoder(keys.serverToClientKey(), keys.serverToClientIvBase());
            encoder = new AeadRecordEncoder(keys.clientToServerKey(), keys.clientToServerIvBase());
        } else {
            decoder = new AeadRecordDecoder(keys.clientToServerKey(), keys.clientToServerIvBase());
            encoder = new AeadRecordEncoder(keys.serverToClientKey(), keys.serverToClientIvBase());
        }

        pipeline.addBefore("splitter", "decrypt", decoder);
        pipeline.addBefore("prepender", "encrypt", encoder);
        accessor.enderlock$setIsEncrypted(true);
    }

    /**
     * Returns {@code true} only if both {@code NetworkManager.isEncrypted} is set AND our AES-256-GCM AEAD codecs are
     * actively installed on the Netty pipeline.
     */
    public static boolean isPqcEncryptionActive(NetworkManager manager) {
        NetworkManagerAccessor accessor = (NetworkManagerAccessor) (Object) manager;
        if (!accessor.enderlock$isEncrypted()) {
            return false;
        }
        Channel channel = accessor.enderlock$getChannel();
        if (channel == null) {
            return false;
        }
        ChannelPipeline pipeline = channel.pipeline();
        return pipeline.get("decrypt") instanceof AeadRecordDecoder
            && pipeline.get("encrypt") instanceof AeadRecordEncoder;
    }
}
