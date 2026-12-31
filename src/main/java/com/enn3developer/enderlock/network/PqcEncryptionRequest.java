package com.enn3developer.enderlock.network;

/**
 * Duck interface implemented by {@code S01PacketEncryptionRequest} to carry EnderLock post-quantum payloads without
 * invoking vanilla's RSA key parser.
 */
public interface PqcEncryptionRequest {

    boolean enderlock$isPqc();

    String enderlock$getServerId();

    byte[] enderlock$getServerHelloBlob();

    byte[] enderlock$getServerNonce();

    void enderlock$setPqcPayload(String serverId, byte[] serverHelloBlob, byte[] serverNonce);
}
