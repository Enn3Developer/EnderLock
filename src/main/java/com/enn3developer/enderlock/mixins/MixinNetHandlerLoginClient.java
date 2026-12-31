package com.enn3developer.enderlock.mixins;

import java.net.InetSocketAddress;
import java.net.SocketAddress;

import net.minecraft.client.Minecraft;
import net.minecraft.client.multiplayer.ServerAddress;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.network.NetHandlerLoginClient;
import net.minecraft.network.NetworkManager;
import net.minecraft.network.login.server.S01PacketEncryptionRequest;
import net.minecraft.network.login.server.S02PacketLoginSuccess;
import net.minecraft.util.ChatComponentText;

import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

import com.enn3developer.enderlock.Config;
import com.enn3developer.enderlock.EnderLock;
import com.enn3developer.enderlock.client.GuiTrustServer;
import com.enn3developer.enderlock.client.KnownHostsStore;
import com.enn3developer.enderlock.client.ParkedHandshake;
import com.enn3developer.enderlock.crypto.AeadChannelSupport;
import com.enn3developer.enderlock.crypto.PqcHandshake;
import com.enn3developer.enderlock.network.PqcEncryptionRequest;

/**
 * Takes over the client side of the encryption handshake for EnderLock's post-quantum protocol.
 *
 * <p>
 * Fail-closed and downgrade-resistant:
 * <ul>
 * <li>For EnderLock PQC servers ({@code ELPQ1:O} / {@code ELPQ1:F}): verifies the server's {@code ML-DSA-87}
 * signature before consulting {@code known_hosts} (TOFU) and only proceeds after a pin match or explicit user
 * approval.</li>
 * <li>For non-EnderLock servers sending legacy vanilla RSA: refuses by default
 * ({@link Config#allowLegacyVanillaFallback}
 * is {@code false}), and ALWAYS refuses if the host is already pinned with a post-quantum identity key in
 * {@code known_hosts}.</li>
 * </ul>
 */
@Mixin(NetHandlerLoginClient.class)
public abstract class MixinNetHandlerLoginClient {

    @Shadow
    @Final
    private Minecraft field_147394_b;

    @Shadow
    @Final
    private NetworkManager field_147393_d;

    @Unique
    private boolean enderlock$pqcHandshakeStarted;

    @Inject(method = "handleLoginSuccess", at = @At("HEAD"), cancellable = true)
    private void enderlock$guardLoginSuccess(S02PacketLoginSuccess packet, CallbackInfo ci) {
        if (this.field_147393_d.isLocalChannel()) {
            return;
        }
        boolean pqcActive = AeadChannelSupport.isPqcEncryptionActive(this.field_147393_d);
        if (this.enderlock$pqcHandshakeStarted && pqcActive) {
            return;
        }

        String address = this.enderlock$resolveAddress();
        KnownHostsStore.HostPin pinned = KnownHostsStore.instance()
            .getPin(address);
        if (this.enderlock$pqcHandshakeStarted) {
            // Server sent S02PacketLoginSuccess in plaintext before completing PQC encryption (e.g. while parked on
            // GUI).
            ci.cancel();
            EnderLock.LOG.error(
                "PLAINTEXT LOGIN BYPASS BLOCKED for {}: received LoginSuccess before AEAD was enabled!",
                address);
            this.field_147393_d.closeChannel(
                new ChatComponentText(
                    "EnderLock: refused unencrypted LoginSuccess before post-quantum handshake completed."));
            return;
        }
        if (pinned != null && pinned.isPqc()) {
            ci.cancel();
            EnderLock.LOG.error(
                "DOWNGRADE BLOCKED for {}: host is pinned with {} but server attempted an unencrypted/legacy login!",
                address,
                pinned.algorithm());
            this.field_147393_d.closeChannel(
                new ChatComponentText(
                    "EnderLock: refused unencrypted or legacy login for post-quantum pinned server (possible downgrade attack)."));
            return;
        }
        if (!Config.allowLegacyVanillaFallback) {
            ci.cancel();
            EnderLock.LOG.warn("Refused unencrypted/legacy login from {} (allowLegacyVanillaFallback=false)", address);
            this.field_147393_d.closeChannel(
                new ChatComponentText(
                    "EnderLock: server attempted an unencrypted login (legacy fallback is disabled in config)."));
        }
    }

    @Inject(method = "handleEncryptionRequest", at = @At("HEAD"), cancellable = true)
    private void enderlock$handleEncryptionRequest(S01PacketEncryptionRequest packet, CallbackInfo ci) {
        PqcEncryptionRequest pqcPacket = (PqcEncryptionRequest) (Object) packet;
        String address = this.enderlock$resolveAddress();
        KnownHostsStore.HostPin pinned = KnownHostsStore.instance()
            .getPin(address);

        if (!pqcPacket.enderlock$isPqc()) {
            if (pinned != null && pinned.isPqc()) {
                ci.cancel();
                EnderLock.LOG.error(
                    "DOWNGRADE BLOCKED for {}: host is pinned with {} but server sent a legacy vanilla RSA request!",
                    address,
                    pinned.algorithm());
                this.field_147393_d.closeChannel(
                    new ChatComponentText(
                        "EnderLock: refused legacy RSA handshake for post-quantum pinned server (possible downgrade attack)."));
                return;
            }
            if (!Config.allowLegacyVanillaFallback) {
                ci.cancel();
                EnderLock.LOG
                    .warn("Refused legacy vanilla RSA handshake from {} (allowLegacyVanillaFallback=false)", address);
                this.field_147393_d.closeChannel(
                    new ChatComponentText(
                        "EnderLock: server does not support post-quantum encryption (legacy RSA fallback is disabled in config)."));
                return;
            }
            EnderLock.LOG
                .warn("Allowing legacy vanilla RSA handshake to {} (allowLegacyVanillaFallback=true)", address);
            return;
        }

        ci.cancel();
        try {
            this.enderlock$processPqc(pqcPacket, address, pinned);
        } catch (Throwable t) {
            EnderLock.LOG.error("Post-quantum encryption handshake failed — closing connection", t);
            this.field_147393_d.closeChannel(
                new ChatComponentText("EnderLock: post-quantum handshake failed (" + t.getMessage() + ")"));
        }
    }

    @Unique
    private void enderlock$processPqc(PqcEncryptionRequest packet, String address, KnownHostsStore.HostPin pinned)
        throws Exception {
        PqcHandshake.ClientSession session = PqcHandshake.ClientSession.verifyServerHello(
            packet.enderlock$getServerId(),
            packet.enderlock$getServerHelloBlob(),
            packet.enderlock$getServerNonce());
        this.enderlock$pqcHandshakeStarted = true;

        ParkedHandshake handshake = new ParkedHandshake(this.field_147394_b, this.field_147393_d, session, address);

        if (pinned != null && pinned.isPqc()
            && session.getFingerprint()
                .equals(pinned.fingerprint())) {
            EnderLock.LOG.info(
                "Server {} key for {} matches known_hosts (mode={}), proceeding",
                pinned.algorithm(),
                address,
                session.isOnlineMode() ? "online" : "offline");
            handshake.resume();
            return;
        }

        if (pinned == null) {
            EnderLock.LOG.info(
                "First post-quantum connection to {} — asking user to confirm ML-DSA-87 fingerprint {}",
                address,
                session.getFingerprint());
        } else {
            EnderLock.LOG.warn(
                "SERVER KEY CHANGED for {}! expected ({}) {} received (ML-DSA-87) {} — asking the user",
                address,
                pinned.algorithm(),
                pinned.fingerprint(),
                session.getFingerprint());
        }
        handshake.parkReadTimeout(Config.loginTimeoutSeconds + 60);
        final GuiTrustServer gui = new GuiTrustServer(handshake, pinned);
        final Minecraft mc = this.field_147394_b;
        mc.func_152344_a(() -> mc.displayGuiScreen(gui));
    }

    /** The address the user typed (server list entry), falling back to the socket address. */
    @Unique
    private String enderlock$resolveAddress() {
        ServerData serverData = this.field_147394_b.func_147104_D();
        if (serverData != null && serverData.serverIP != null) {
            ServerAddress parsed = ServerAddress.func_78860_a(serverData.serverIP);
            if (parsed != null) {
                return KnownHostsStore.normalizeAddress(parsed.getIP(), parsed.getPort());
            }
        }
        SocketAddress socketAddress = this.field_147393_d.getSocketAddress();
        if (socketAddress instanceof InetSocketAddress inet) {
            return KnownHostsStore.normalizeAddress(inet.getHostString(), inet.getPort());
        }
        return KnownHostsStore.normalizeAddress(String.valueOf(socketAddress), 0);
    }
}
