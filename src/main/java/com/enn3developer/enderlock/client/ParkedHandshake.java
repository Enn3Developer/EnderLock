package com.enn3developer.enderlock.client;

import java.io.IOException;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import net.minecraft.client.Minecraft;
import net.minecraft.network.NetworkManager;
import net.minecraft.network.login.client.C01PacketEncryptionResponse;
import net.minecraft.util.ChatComponentText;
import net.minecraft.util.ChatComponentTranslation;
import net.minecraft.util.IChatComponent;

import com.enn3developer.enderlock.EnderLock;
import com.enn3developer.enderlock.crypto.AeadChannelSupport;
import com.enn3developer.enderlock.crypto.PqcHandshake;
import com.enn3developer.enderlock.crypto.PqcProtocol;
import com.enn3developer.enderlock.crypto.PqcSessionKeys;
import com.enn3developer.enderlock.mixins.NetworkManagerAccessor;
import com.enn3developer.enderlock.network.PqcPackets;
import com.mojang.authlib.exceptions.AuthenticationException;
import com.mojang.authlib.exceptions.AuthenticationUnavailableException;
import com.mojang.authlib.exceptions.InvalidCredentialsException;
import com.mojang.authlib.yggdrasil.YggdrasilAuthenticationService;

import io.netty.channel.Channel;
import io.netty.handler.timeout.ReadTimeoutHandler;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.GenericFutureListener;

/**
 * A verified post-quantum login handshake halted before encapsulation and {@code C01PacketEncryptionResponse} are sent.
 * Encryption is not yet enabled at this point, so waiting on the trust GUI is safe; the server waits with its raised
 * login timeout until the player decides.
 */
public final class ParkedHandshake {

    /** Vanilla client read timeout (seconds), restored when the handshake resumes. */
    private static final int VANILLA_READ_TIMEOUT = 20;

    private final Minecraft minecraft;
    private final NetworkManager networkManager;
    private final PqcHandshake.ClientSession clientSession;
    private final String address;
    private final AtomicBoolean resolved = new AtomicBoolean(false);

    public ParkedHandshake(Minecraft minecraft, NetworkManager networkManager, PqcHandshake.ClientSession clientSession,
        String address) {
        this.minecraft = minecraft;
        this.networkManager = networkManager;
        this.clientSession = clientSession;
        this.address = address;
    }

    public NetworkManager getNetworkManager() {
        return networkManager;
    }

    public String getAddress() {
        return address;
    }

    public String getFingerprint() {
        return clientSession.getFingerprint();
    }

    public boolean isOnlineMode() {
        return clientSession.isOnlineMode();
    }

    /**
     * Extends the client-side netty read timeout so the connection survives while the user is on the trust screen (the
     * server sends nothing while we are parked).
     */
    public void parkReadTimeout(int seconds) {
        replaceReadTimeout(seconds);
    }

    /** User trusts the key: persist the pin first (crash-safe), then complete and resume the handshake. */
    public void accept() {
        if (resolved.get()) {
            return;
        }
        try {
            KnownHostsStore.instance()
                .pin(address, PqcProtocol.IDENTITY_ALGORITHM, getFingerprint());
        } catch (IOException e) {
            EnderLock.LOG.error("Could not save known_hosts — you may be prompted again on the next connect", e);
        }
        resume();
    }

    /**
     * Completes hybrid ML-KEM-1024 + X448 encapsulation, performs Mojang session join if the server is online-mode,
     * sends the PQC Encryption Response, and enables AES-256-GCM once it is flushed.
     */
    public void resume() {
        if (!resolved.compareAndSet(false, true)) {
            return;
        }
        replaceReadTimeout(VANILLA_READ_TIMEOUT);

        final PqcHandshake.ClientResponse response;
        try {
            response = clientSession.finish();
        } catch (Throwable t) {
            EnderLock.LOG.error("Failed to complete post-quantum key exchange — closing connection", t);
            networkManager.closeChannel(new ChatComponentText("EnderLock: post-quantum key exchange failed"));
            return;
        }

        if (clientSession.isOnlineMode()) {
            Thread authThread = new Thread(() -> completeOnlineJoinAndSend(response), "EnderLock Mojang Session Join");
            authThread.setDaemon(true);
            authThread.start();
        } else {
            response.sessionKeys()
                .wipeHandshakeSecrets();
            sendResponseAndEnableAead(response);
        }
    }

    private void completeOnlineJoinAndSend(PqcHandshake.ClientResponse response) {
        PqcSessionKeys keys = response.sessionKeys();
        try {
            String serverIdHash = PqcHandshake.computeMojangServerIdHash(
                clientSession.getServerId(),
                keys.mojangSessionSecret(),
                clientSession.getIdentityPublicKeyEncoded());
            keys.wipeHandshakeSecrets();

            new YggdrasilAuthenticationService(
                minecraft.getProxy(),
                UUID.randomUUID()
                    .toString()).createMinecraftSessionService()
                        .joinServer(
                            minecraft.getSession()
                                .func_148256_e(),
                            minecraft.getSession()
                                .getToken(),
                            serverIdHash);
        } catch (AuthenticationUnavailableException e) {
            closeOnMainThread(
                new ChatComponentTranslation(
                    "disconnect.loginFailedInfo",
                    new ChatComponentTranslation("disconnect.loginFailedInfo.serversUnavailable")));
            return;
        } catch (InvalidCredentialsException e) {
            closeOnMainThread(
                new ChatComponentTranslation(
                    "disconnect.loginFailedInfo",
                    new ChatComponentTranslation("disconnect.loginFailedInfo.invalidSession")));
            return;
        } catch (AuthenticationException e) {
            closeOnMainThread(new ChatComponentTranslation("disconnect.loginFailedInfo", e.getMessage()));
            return;
        } catch (Throwable t) {
            EnderLock.LOG.error("Unexpected error during Mojang session join — closing connection", t);
            closeOnMainThread(new ChatComponentText("EnderLock: online-mode authentication failed"));
            return;
        }

        sendResponseAndEnableAead(response);
    }

    private void closeOnMainThread(IChatComponent reason) {
        minecraft.func_152344_a(() -> networkManager.closeChannel(reason));
    }

    private void sendResponseAndEnableAead(PqcHandshake.ClientResponse response) {
        if (!networkManager.isChannelOpen()) {
            return;
        }
        final NetworkManager manager = this.networkManager;
        final PqcSessionKeys keys = response.sessionKeys();
        C01PacketEncryptionResponse packet = PqcPackets
            .createEncryptionResponse(response.clientPayloadBytes(), response.clientConfirmTag());
        manager.scheduleOutboundPacket(
            packet,
            new GenericFutureListener[] { (GenericFutureListener<Future<? super Void>>) future -> {
                if (!future.isSuccess()) {
                    EnderLock.LOG
                        .error("Failed to send post-quantum encryption response — closing connection", future.cause());
                    manager.closeChannel(new ChatComponentText("EnderLock: failed to send encryption response"));
                    return;
                }
                try {
                    AeadChannelSupport.enablePqcEncryption(manager, keys, true);
                } catch (Throwable t) {
                    // fail closed: never continue on a half-encrypted pipeline
                    EnderLock.LOG.error("Failed to enable post-quantum AEAD encryption — closing connection", t);
                    manager.closeChannel(new ChatComponentText("EnderLock: failed to enable encryption"));
                }
            } });
    }

    /** User refuses: close the channel with a clear reason (shown on the vanilla disconnect screen). */
    public void disconnect(String reason) {
        if (!resolved.compareAndSet(false, true)) {
            return;
        }
        networkManager.closeChannel(new ChatComponentText(reason));
    }

    private void replaceReadTimeout(int seconds) {
        try {
            Channel channel = ((NetworkManagerAccessor) (Object) networkManager).enderlock$getChannel();
            if (channel != null && channel.pipeline()
                .get("timeout") != null) {
                channel.pipeline()
                    .replace("timeout", "timeout", new ReadTimeoutHandler(seconds));
            }
        } catch (Exception e) {
            EnderLock.LOG.warn("Could not adjust the network read timeout", e);
        }
    }
}
