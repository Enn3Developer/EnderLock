package com.enn3developer.enderlock.client;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

import com.enn3developer.enderlock.Config;
import com.enn3developer.enderlock.EnderLock;
import com.enn3developer.enderlock.crypto.PqcProtocol;

/**
 * SSH-style known-hosts store ({@code config/enderlock/known_hosts}).
 *
 * <p>
 * Format: {@code normalized_address ML-DSA-87 SHA256-fingerprint}. Legacy v1 two-column entries
 * ({@code normalized_address SHA256-fingerprint}) are preserved as algorithm {@code RSA} so upgrading a server from
 * legacy RSA to post-quantum {@code ML-DSA-87} triggers an explicit confirmation prompt instead of silently dropping
 * the previous pin.
 */
public final class KnownHostsStore {

    public static final String LEGACY_RSA_ALGORITHM = "RSA";

    private static final Pattern FINGERPRINT_PATTERN = Pattern.compile("^[0-9A-F]{2}(?::[0-9A-F]{2}){31}$");
    private static final int DEFAULT_PORT = 25565;

    private static KnownHostsStore instance;

    private final File file;
    private final Map<String, HostPin> pins = new HashMap<>();

    public record HostPin(String algorithm, String fingerprint) {

        public boolean isPqc() {
            return PqcProtocol.IDENTITY_ALGORITHM.equals(algorithm);
        }
    }

    public static synchronized KnownHostsStore instance() {
        if (instance == null) {
            instance = new KnownHostsStore(new File(Config.getEnderLockDir(), "known_hosts"));
        }
        return instance;
    }

    /** Package-private for unit tests. */
    KnownHostsStore(File file) {
        this.file = file;
        load();
    }

    private void load() {
        if (!file.isFile()) {
            return;
        }
        try {
            List<String> lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
            for (String raw : lines) {
                String line = raw.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split("\\s+");
                if (parts.length == 3 && isSupportedAlgorithm(parts[1])
                    && FINGERPRINT_PATTERN.matcher(parts[2])
                        .matches()) {
                    pins.put(parts[0].toLowerCase(Locale.ROOT), new HostPin(parts[1], parts[2]));
                } else if (parts.length == 2 && FINGERPRINT_PATTERN.matcher(parts[1])
                    .matches()) {
                        // Legacy EnderLock v1 RSA pin: keep so the user sees an explicit key-upgrade prompt.
                        pins.put(parts[0].toLowerCase(Locale.ROOT), new HostPin(LEGACY_RSA_ALGORITHM, parts[1]));
                    } else {
                        EnderLock.LOG.warn(
                            "Corrupted known_hosts entry ignored (server will re-prompt, file heals on next trust): '{}'",
                            line);
                    }
            }
        } catch (Exception e) {
            pins.clear();
            EnderLock.LOG.warn(
                "known_hosts is unreadable — treating every server as unknown; the file is rewritten on the next trust",
                e);
        }
    }

    private static boolean isSupportedAlgorithm(String alg) {
        return PqcProtocol.IDENTITY_ALGORITHM.equals(alg) || LEGACY_RSA_ALGORITHM.equals(alg);
    }

    /** The pinned host entry for a normalized address, or null if unknown. */
    public synchronized HostPin getPin(String normalizedAddress) {
        return pins.get(normalizedAddress);
    }

    /** Pins (or replaces) the host's post-quantum identity fingerprint and flushes to disk before returning. */
    public synchronized void pin(String normalizedAddress, String algorithm, String fingerprint) throws IOException {
        pins.put(normalizedAddress, new HostPin(algorithm, fingerprint));
        save();
    }

    private void save() throws IOException {
        File dir = file.getParentFile();
        if (dir != null && !dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Could not create " + dir);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("# EnderLock known hosts — trusted server identity key fingerprints (SHA-256).\n");
        sb.append("# Format: <host:port> <algorithm> <SHA-256>\n");
        sb.append("# Delete a line to forget a server; you will be prompted again on the next connect.\n");
        for (Map.Entry<String, HostPin> entry : new TreeMap<>(pins).entrySet()) {
            sb.append(entry.getKey())
                .append(' ')
                .append(
                    entry.getValue()
                        .algorithm())
                .append(' ')
                .append(
                    entry.getValue()
                        .fingerprint())
                .append('\n');
        }
        File tmp = new File(dir, file.getName() + ".tmp");
        Files.write(
            tmp.toPath(),
            sb.toString()
                .getBytes(StandardCharsets.UTF_8));
        try {
            Files
                .move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** Lowercased host with an explicit port, so {@code Example.org} and {@code example.org:25565} match. */
    public static String normalizeAddress(String host, int port) {
        String h = host.trim()
            .toLowerCase(Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        int p = port > 0 ? port : DEFAULT_PORT;
        if (h.indexOf(':') >= 0) {
            // bare IPv6 literal
            return "[" + h + "]:" + p;
        }
        return h + ":" + p;
    }
}
