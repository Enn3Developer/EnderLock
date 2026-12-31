package com.enn3developer.enderlock.crypto;

import java.util.Arrays;

import javax.crypto.SecretKey;

/**
 * Directional symmetric session keys and handshake authenticators derived via HKDF-SHA-512.
 */
public final class PqcSessionKeys {

    private final SecretKey clientToServerKey;
    private final byte[] clientToServerIvBase;
    private final SecretKey serverToClientKey;
    private final byte[] serverToClientIvBase;
    private final byte[] clientConfirmTag;
    private final byte[] mojangSessionSecret;

    public PqcSessionKeys(SecretKey clientToServerKey, byte[] clientToServerIvBase, SecretKey serverToClientKey,
        byte[] serverToClientIvBase, byte[] clientConfirmTag, byte[] mojangSessionSecret) {
        this.clientToServerKey = clientToServerKey;
        this.clientToServerIvBase = clientToServerIvBase.clone();
        this.serverToClientKey = serverToClientKey;
        this.serverToClientIvBase = serverToClientIvBase.clone();
        this.clientConfirmTag = clientConfirmTag.clone();
        this.mojangSessionSecret = mojangSessionSecret.clone();
    }

    public SecretKey clientToServerKey() {
        return clientToServerKey;
    }

    public byte[] clientToServerIvBase() {
        return clientToServerIvBase.clone();
    }

    public SecretKey serverToClientKey() {
        return serverToClientKey;
    }

    public byte[] serverToClientIvBase() {
        return serverToClientIvBase.clone();
    }

    public byte[] clientConfirmTag() {
        return clientConfirmTag.clone();
    }

    public byte[] mojangSessionSecret() {
        return mojangSessionSecret.clone();
    }

    /** Zeroes one-time handshake secrets once authentication has completed. */
    public void wipeHandshakeSecrets() {
        Arrays.fill(clientConfirmTag, (byte) 0);
        Arrays.fill(mojangSessionSecret, (byte) 0);
    }
}
