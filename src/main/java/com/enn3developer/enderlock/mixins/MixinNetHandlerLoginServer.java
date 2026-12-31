package com.enn3developer.enderlock.mixins;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.SecretKey;

import net.minecraft.network.NetworkManager;
import net.minecraft.network.Packet;
import net.minecraft.network.login.client.C00PacketLoginStart;
import net.minecraft.network.login.client.C01PacketEncryptionResponse;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.NetHandlerLoginServer;

import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.Redirect;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

import com.enn3developer.enderlock.Config;
import com.enn3developer.enderlock.EnderLock;
import com.enn3developer.enderlock.crypto.AeadChannelSupport;
import com.enn3developer.enderlock.crypto.PqcHandshake;
import com.enn3developer.enderlock.crypto.PqcSessionKeys;
import com.enn3developer.enderlock.crypto.ServerKeyManager;
import com.enn3developer.enderlock.network.PqcEncryptionResponse;
import com.enn3developer.enderlock.network.PqcPackets;
import com.mojang.authlib.GameProfile;
import com.mojang.authlib.exceptions.AuthenticationUnavailableException;

import cpw.mods.fml.common.network.internal.FMLNetworkHandler;
import io.netty.channel.Channel;
import io.netty.handler.timeout.ReadTimeoutHandler;
import io.netty.util.concurrent.GenericFutureListener;

/**
 * Replaces the server-side login encryption handshake with EnderLock's post-quantum hybrid protocol
 * ({@code ML-DSA-87} + ephemeral {@code ML-KEM-1024 + X448} + {@code HKDF-SHA-512} + {@code AES-256-GCM}) for BOTH
 * offline-mode and online-mode servers.
 *
 * <p>
 * Fail-closed by construction: vanilla's own {@code LoginState} machine remains in charge ({@code HELLO} →
 * {@code KEY} → {@code AUTHENTICATING} → {@code ACCEPTED}). Local (single-player) channels and disabled config are left
 * untouched. Any cryptographic error or missing server identity key immediately aborts the login with no plaintext or
 * legacy RSA fallback.
 */
@Mixin(NetHandlerLoginServer.class)
public abstract class MixinNetHandlerLoginServer {

    @Shadow
    @Final
    private static AtomicInteger field_147331_b;

    @Shadow
    @Final
    private MinecraftServer field_147327_f;

    @Shadow
    @Final
    public NetworkManager field_147333_a;

    @Shadow
    @Final
    private byte[] field_147330_e;

    @Shadow
    private GameProfile field_147337_i;

    @Shadow
    public abstract void func_147322_a(String reason);

    @Shadow
    public abstract void func_147326_c();

    @Shadow
    protected abstract GameProfile func_152506_a(GameProfile original);

    @Unique
    private boolean enderlock$engaged;

    @Unique
    private boolean enderlock$aborted;

    @Unique
    private PqcHandshake.ServerSession enderlock$serverSession;

    @Unique
    private PqcSessionKeys enderlock$sessionKeys;

    @Unique
    private boolean enderlock$onlineMode;

    @Unique
    private String enderlock$serverId;

    @Unique
    private byte[] enderlock$identityPubEncoded;

    @Unique
    private volatile boolean enderlock$onlineAuthReady;

    @Unique
    private GameProfile enderlock$onlineVerifiedProfile;

    @Inject(method = "processLoginStart", at = @At("HEAD"), cancellable = true)
    private void enderlock$guardLoginStart(C00PacketLoginStart packet, CallbackInfo ci) {
        if (this.enderlock$aborted) {
            ci.cancel();
            return;
        }
        if (!Config.enabled || this.field_147333_a.isLocalChannel()) {
            return;
        }
        if (ServerKeyManager.getKeyPair() == null) {
            this.enderlock$aborted = true;
            this.func_147322_a(
                "EnderLock: the server post-quantum identity key is unavailable. Contact the administrator.");
            ci.cancel();
        }
    }

    /**
     * Engages EnderLock PQC on every non-local connection (both offline-mode and online-mode) and returns {@code true}
     * so vanilla transitions {@code LoginState} from {@code HELLO} to {@code KEY}.
     */
    @Redirect(
        method = "processLoginStart",
        at = @At(value = "INVOKE", target = "Lnet/minecraft/server/MinecraftServer;isServerInOnlineMode()Z"))
    private boolean enderlock$forceEncryptedLogin(MinecraftServer server) {
        if (!Config.enabled || this.field_147333_a.isLocalChannel()) {
            return server.isServerInOnlineMode();
        }
        KeyPair identity = ServerKeyManager.getKeyPair();
        if (identity == null) {
            this.enderlock$aborted = true;
            this.func_147322_a(
                "EnderLock: the server post-quantum identity key is unavailable. Contact the administrator.");
            return true;
        }
        try {
            this.enderlock$serverSession = PqcHandshake.ServerSession.create(identity, server.isServerInOnlineMode());
        } catch (Exception e) {
            EnderLock.LOG.error("Failed to create EnderLock post-quantum handshake session", e);
            this.enderlock$aborted = true;
            this.func_147322_a("EnderLock: internal cryptographic error. Contact the administrator.");
            return true;
        }
        this.enderlock$engaged = true;
        this.enderlock$replaceReadTimeout(Config.loginTimeoutSeconds + 30);
        return true;
    }

    /** Supplies the persistent ML-DSA-87 KeyPair wherever vanilla accesses {@code server.getKeyPair()}. */
    @Redirect(
        method = { "processLoginStart", "processEncryptionResponse" },
        at = @At(
            value = "INVOKE",
            target = "Lnet/minecraft/server/MinecraftServer;getKeyPair()Ljava/security/KeyPair;"))
    private KeyPair enderlock$usePersistentKeyPair(MinecraftServer server) {
        return (this.enderlock$engaged || this.enderlock$aborted) ? ServerKeyManager.getKeyPair() : server.getKeyPair();
    }

    /** Replaces the vanilla RSA S01 Encryption Request with our signed PQC S01 payload. */
    @Redirect(
        method = "processLoginStart",
        at = @At(
            value = "INVOKE",
            target = "Lnet/minecraft/network/NetworkManager;scheduleOutboundPacket(Lnet/minecraft/network/Packet;[Lio/netty/util/concurrent/GenericFutureListener;)V"))
    private void enderlock$sendPqcEncryptionRequest(NetworkManager manager, Packet packet,
        GenericFutureListener... listeners) {
        if (!this.enderlock$engaged) {
            if (!this.enderlock$aborted) {
                manager.scheduleOutboundPacket(packet, listeners);
            }
            return;
        }
        if (this.enderlock$aborted || this.enderlock$serverSession == null) {
            return;
        }
        Packet pqcRequest = PqcPackets.createEncryptionRequest(
            this.enderlock$serverSession.getServerId(),
            this.enderlock$serverSession.getServerHelloBlob(),
            this.enderlock$serverSession.getServerNonce());
        manager.scheduleOutboundPacket(pqcRequest, listeners);
    }

    @Inject(method = "processEncryptionResponse", at = @At("HEAD"), cancellable = true)
    private void enderlock$guardEncryptionResponse(C01PacketEncryptionResponse packet, CallbackInfo ci) {
        if (this.enderlock$aborted) {
            ci.cancel();
        }
    }

    /**
     * Completes the ML-KEM-1024 + X448 decapsulation and constant-time client confirmation tag check in place of
     * vanilla's RSA verify-token decryption. Any failure throws, causing Netty to disconnect fail-closed.
     */
    @Redirect(
        method = "processEncryptionResponse",
        at = @At(
            value = "INVOKE",
            target = "Lnet/minecraft/network/login/client/C01PacketEncryptionResponse;func_149299_b(Ljava/security/PrivateKey;)[B"))
    private byte[] enderlock$completePqcHandshake(C01PacketEncryptionResponse packet, PrivateKey privateKey) {
        if (!this.enderlock$engaged) {
            return packet.func_149299_b(privateKey);
        }
        PqcHandshake.ServerSession session = this.enderlock$serverSession;
        this.enderlock$serverSession = null;
        if (session == null) {
            throw new IllegalStateException("EnderLock post-quantum handshake session missing");
        }
        PqcEncryptionResponse pqcResponse = (PqcEncryptionResponse) (Object) packet;
        try {
            this.enderlock$sessionKeys = session
                .complete(pqcResponse.enderlock$getClientPayloadBlob(), pqcResponse.enderlock$getClientConfirmTag());
            this.enderlock$onlineMode = session.isOnlineMode();
            this.enderlock$serverId = session.getServerId();
            this.enderlock$identityPubEncoded = session.getIdentityPublicKeyEncoded();
        } catch (Exception e) {
            EnderLock.LOG.warn(
                "Rejected invalid EnderLock post-quantum handshake from {}: {}",
                this.field_147333_a.getSocketAddress(),
                e.getMessage());
            throw new IllegalStateException("EnderLock post-quantum handshake failed", e);
        }
        return this.field_147330_e;
    }

    /** Supplies a non-null key reference in place of vanilla's RSA shared-secret decryption. */
    @Redirect(
        method = "processEncryptionResponse",
        at = @At(
            value = "INVOKE",
            target = "Lnet/minecraft/network/login/client/C01PacketEncryptionResponse;func_149300_a(Ljava/security/PrivateKey;)Ljavax/crypto/SecretKey;"))
    private SecretKey enderlock$provideSessionSecretPlaceholder(C01PacketEncryptionResponse packet,
        PrivateKey privateKey) {
        if (!this.enderlock$engaged) {
            return packet.func_149300_a(privateKey);
        }
        return this.enderlock$sessionKeys.clientToServerKey();
    }

    /** Installs AES-256-GCM AEAD record encryption instead of vanilla's AES-128-CFB8. */
    @Redirect(
        method = "processEncryptionResponse",
        at = @At(
            value = "INVOKE",
            target = "Lnet/minecraft/network/NetworkManager;enableEncryption(Ljavax/crypto/SecretKey;)V"))
    private void enderlock$enablePqcAead(NetworkManager manager, SecretKey ignored) {
        if (!this.enderlock$engaged) {
            manager.enableEncryption(ignored);
            return;
        }
        AeadChannelSupport.enablePqcEncryption(manager, this.enderlock$sessionKeys, false);
    }

    /**
     * Runs right after AEAD encryption is enabled and vanilla transitioned to {@code LoginState.AUTHENTICATING}.
     * Offline-mode servers complete login immediately; online-mode servers verify the player's Mojang session against
     * the PQC-derived {@code serverIdHash} on a background thread.
     */
    @Inject(
        method = "processEncryptionResponse",
        at = @At(
            value = "INVOKE",
            target = "Lnet/minecraft/network/NetworkManager;enableEncryption(Ljavax/crypto/SecretKey;)V",
            shift = At.Shift.AFTER),
        cancellable = true)
    private void enderlock$finishAfterEncryption(C01PacketEncryptionResponse packet, CallbackInfo ci) {
        if (!this.enderlock$engaged) {
            return;
        }
        ci.cancel();
        this.enderlock$replaceReadTimeout(FMLNetworkHandler.READ_TIMEOUT);

        PqcSessionKeys keys = this.enderlock$sessionKeys;
        this.enderlock$sessionKeys = null;

        if (!this.enderlock$onlineMode) {
            keys.wipeHandshakeSecrets();
            EnderLock.LOG.info("Post-quantum encrypted offline login from {}", this.field_147333_a.getSocketAddress());
            this.func_147326_c();
            return;
        }

        final String serverIdHash;
        try {
            serverIdHash = PqcHandshake.computeMojangServerIdHash(
                this.enderlock$serverId,
                keys.mojangSessionSecret(),
                this.enderlock$identityPubEncoded);
        } catch (Exception e) {
            keys.wipeHandshakeSecrets();
            EnderLock.LOG.error("Failed to compute Mojang session hash", e);
            this.func_147322_a("EnderLock: internal authentication error");
            return;
        } finally {
            keys.wipeHandshakeSecrets();
        }

        final GameProfile requestedProfile = this.field_147337_i;
        Thread authThread = new Thread(
            () -> this.enderlock$verifyOnlineSession(requestedProfile, serverIdHash),
            "EnderLock User Authenticator #" + field_147331_b.incrementAndGet());
        authThread.setDaemon(true);
        authThread.start();
    }

    @Unique
    private void enderlock$verifyOnlineSession(GameProfile requestedProfile, String serverIdHash) {
        try {
            GameProfile verified = this.field_147327_f.func_147130_as()
                .hasJoinedServer(new GameProfile((UUID) null, requestedProfile.getName()), serverIdHash);
            if (verified != null) {
                EnderLock.LOG.info(
                    "Post-quantum encrypted online login verified: {} (UUID {}) from {}",
                    verified.getName(),
                    verified.getId(),
                    this.field_147333_a.getSocketAddress());
                this.enderlock$onlineVerifiedProfile = verified;
                this.enderlock$onlineAuthReady = true;
            } else if (this.field_147327_f.isSinglePlayer()) {
                EnderLock.LOG.warn("Failed to verify username in single-player LAN mode, allowing offline profile");
                this.enderlock$onlineVerifiedProfile = this.func_152506_a(requestedProfile);
                this.enderlock$onlineAuthReady = true;
            } else {
                this.func_147322_a("Failed to verify username!");
                EnderLock.LOG
                    .error("Username '{}' tried to join with an invalid Mojang session", requestedProfile.getName());
            }
        } catch (AuthenticationUnavailableException e) {
            if (this.field_147327_f.isSinglePlayer()) {
                EnderLock.LOG
                    .warn("Authentication servers are down in single-player LAN mode, allowing offline profile");
                this.enderlock$onlineVerifiedProfile = this.func_152506_a(requestedProfile);
                this.enderlock$onlineAuthReady = true;
            } else {
                this.func_147322_a("Authentication servers are down. Please try again later, sorry!");
                EnderLock.LOG.error("Couldn't verify username because Mojang authentication servers are unavailable");
            }
        } catch (Exception e) {
            EnderLock.LOG.error("Unexpected error while verifying Mojang session", e);
            this.func_147322_a("Failed to verify username!");
        }
    }

    /** Completes verified online-mode logins on the server main thread, mirroring vanilla's READY_TO_ACCEPT tick. */
    @Inject(method = "onNetworkTick", at = @At("HEAD"))
    private void enderlock$completeOnlineLoginOnTick(CallbackInfo ci) {
        if (this.enderlock$onlineAuthReady) {
            this.enderlock$onlineAuthReady = false;
            GameProfile verified = this.enderlock$onlineVerifiedProfile;
            this.enderlock$onlineVerifiedProfile = null;
            if (verified != null && this.field_147333_a.isChannelOpen()) {
                this.field_147337_i = verified;
                this.func_147326_c();
            }
        }
    }

    /** Raises the login timeout on engaged connections; the client may be waiting on the trust screen. */
    @Redirect(
        method = "onNetworkTick",
        at = @At(
            value = "FIELD",
            target = "Lcpw/mods/fml/common/network/internal/FMLNetworkHandler;LOGIN_TIMEOUT:I",
            remap = false))
    private int enderlock$extendLoginTimeout() {
        int vanilla = FMLNetworkHandler.LOGIN_TIMEOUT;
        return this.enderlock$engaged ? Math.max(Config.loginTimeoutSeconds * 20, vanilla) : vanilla;
    }

    @Unique
    private void enderlock$replaceReadTimeout(int seconds) {
        try {
            Channel channel = ((NetworkManagerAccessor) (Object) this.field_147333_a).enderlock$getChannel();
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
