package com.enn3developer.enderlock.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.enn3developer.enderlock.crypto.FingerprintUtil;
import com.enn3developer.enderlock.crypto.PqcProtocol;

class KnownHostsStoreTest {

    @Test
    void preservesLegacyRsaPinsAndPersistsPqcPins(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("known_hosts");
        String legacyFp = FingerprintUtil.sha256Fingerprint("legacy-rsa-key".getBytes(StandardCharsets.UTF_8));
        String pqcFp = FingerprintUtil.sha256Fingerprint("mldsa87-key".getBytes(StandardCharsets.UTF_8));

        Files.writeString(
            file,
            "# comment\n" + "legacy.gtnh.org:25565 " + legacyFp + "\n" + "corrupted-line-here\n",
            StandardCharsets.UTF_8);

        KnownHostsStore store = new KnownHostsStore(file.toFile());
        KnownHostsStore.HostPin legacy = store.getPin("legacy.gtnh.org:25565");
        assertNotNull(legacy);
        assertEquals(KnownHostsStore.LEGACY_RSA_ALGORITHM, legacy.algorithm());
        assertEquals(legacyFp, legacy.fingerprint());
        assertFalse(legacy.isPqc());

        assertNull(store.getPin("unknown.gtnh.org:25565"));

        store.pin("pqc.gtnh.org:25565", PqcProtocol.IDENTITY_ALGORITHM, pqcFp);

        // Reload from disk and verify both entries survive cleanly.
        KnownHostsStore reloaded = new KnownHostsStore(file.toFile());
        KnownHostsStore.HostPin reloadedPqc = reloaded.getPin("pqc.gtnh.org:25565");
        assertNotNull(reloadedPqc);
        assertEquals(PqcProtocol.IDENTITY_ALGORITHM, reloadedPqc.algorithm());
        assertEquals(pqcFp, reloadedPqc.fingerprint());
        assertTrue(reloadedPqc.isPqc());

        KnownHostsStore.HostPin reloadedLegacy = reloaded.getPin("legacy.gtnh.org:25565");
        assertNotNull(reloadedLegacy);
        assertEquals(KnownHostsStore.LEGACY_RSA_ALGORITHM, reloadedLegacy.algorithm());
        assertFalse(reloadedLegacy.isPqc());
    }

    @Test
    void normalizesHostAndPort() {
        assertEquals("example.org:25565", KnownHostsStore.normalizeAddress("Example.ORG", 0));
        assertEquals("example.org:25566", KnownHostsStore.normalizeAddress("example.org", 25566));
        assertEquals("[2001:db8::1]:25565", KnownHostsStore.normalizeAddress("[2001:DB8::1]", 25565));
    }
}
