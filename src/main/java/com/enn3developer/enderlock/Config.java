package com.enn3developer.enderlock;

import java.io.File;

import net.minecraftforge.common.config.Configuration;

public class Config {

    /**
     * Server-side master switch. When true, both offline-mode and online-mode TCP logins use EnderLock's post-quantum
     * hybrid handshake and AES-256-GCM transport encryption. When false, vanilla login behavior is left untouched.
     */
    public static boolean enabled = true;

    /**
     * Login timeout in seconds, applied on the server to connections going through the EnderLock handshake and on the
     * client as the window in which the trust screen may stay open. Vanilla kicks after 30 seconds, which is not enough
     * for a user reading a fingerprint confirmation screen.
     */
    public static int loginTimeoutSeconds = 300;

    /**
     * Client-side: whether to allow falling back to vanilla's legacy RSA-1024 + AES-128-CFB8 handshake when connecting
     * to a server that does not have EnderLock installed. Disabled by default to prevent downgrade attacks; even when
     * enabled, hosts already pinned with a post-quantum key in {@code known_hosts} will never downgrade.
     */
    public static boolean allowLegacyVanillaFallback = false;

    private static File enderLockDir;

    public static void synchronizeConfiguration(File configFile, File modConfigDir) {
        enderLockDir = new File(modConfigDir, "enderlock");

        Configuration configuration = new Configuration(configFile);

        enabled = configuration.getBoolean(
            "enabled",
            Configuration.CATEGORY_GENERAL,
            enabled,
            "Master switch for the server side. When true, both offline-mode and online-mode logins require"
                + " EnderLock post-quantum encryption (ML-DSA-87 + ML-KEM-1024/X448 + AES-256-GCM).");
        loginTimeoutSeconds = configuration.getInt(
            "loginTimeoutSeconds",
            Configuration.CATEGORY_GENERAL,
            loginTimeoutSeconds,
            30,
            3600,
            "Login timeout in seconds for connections handled by EnderLock. Raised well above vanilla's 30s"
                + " because the client may sit on the key-confirmation screen.");
        allowLegacyVanillaFallback = configuration.getBoolean(
            "allowLegacyVanillaFallback",
            "client",
            allowLegacyVanillaFallback,
            "Allow connecting to non-EnderLock servers using vanilla RSA-1024 + AES-128-CFB8 encryption."
                + " Disabled by default to prevent downgrade attacks. Even when enabled, servers previously pinned"
                + " with a post-quantum key in known_hosts will never be downgraded.");

        if (configuration.hasChanged()) {
            configuration.save();
        }
    }

    /** Directory holding the server keypair and the client known_hosts file ({@code config/enderlock}). */
    public static File getEnderLockDir() {
        File dir = enderLockDir;
        if (dir == null) {
            throw new IllegalStateException("EnderLock configuration has not been initialised yet");
        }
        if (!dir.isDirectory() && !dir.mkdirs()) {
            EnderLock.LOG.error("Could not create directory {}", dir);
        }
        return dir;
    }
}
