package com.enn3developer.enderlock.network;

/**
 * Duck interface implemented by {@code C01PacketEncryptionResponse} to carry raw EnderLock post-quantum key exchange
 * payloads and confirmation tags without invoking vanilla's RSA cipher.
 */
public interface PqcEncryptionResponse {

    byte[] enderlock$getClientPayloadBlob();

    byte[] enderlock$getClientConfirmTag();

    void enderlock$setPqcPayload(byte[] clientPayloadBlob, byte[] clientConfirmTag);
}
