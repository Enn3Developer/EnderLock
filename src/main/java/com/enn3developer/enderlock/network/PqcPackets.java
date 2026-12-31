package com.enn3developer.enderlock.network;

import net.minecraft.network.login.client.C01PacketEncryptionResponse;
import net.minecraft.network.login.server.S01PacketEncryptionRequest;

/** Factory helpers for constructing PQC-carrying Minecraft login encryption packets. */
public final class PqcPackets {

    private PqcPackets() {}

    public static S01PacketEncryptionRequest createEncryptionRequest(String serverId, byte[] serverHelloBlob,
        byte[] serverNonce) {
        S01PacketEncryptionRequest packet = new S01PacketEncryptionRequest();
        ((PqcEncryptionRequest) (Object) packet).enderlock$setPqcPayload(serverId, serverHelloBlob, serverNonce);
        return packet;
    }

    public static C01PacketEncryptionResponse createEncryptionResponse(byte[] clientPayloadBlob,
        byte[] clientConfirmTag) {
        C01PacketEncryptionResponse packet = new C01PacketEncryptionResponse();
        ((PqcEncryptionResponse) (Object) packet).enderlock$setPqcPayload(clientPayloadBlob, clientConfirmTag);
        return packet;
    }
}
