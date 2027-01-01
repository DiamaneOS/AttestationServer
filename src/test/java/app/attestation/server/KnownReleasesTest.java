package app.attestation.server;

import app.attestation.server.sqlite.SQLiteConnection;
import com.google.common.io.BaseEncoding;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static app.attestation.server.TestDatabases.account;
import static app.attestation.server.TestDatabases.attestation;
import static app.attestation.server.TestDatabases.bytes;
import static app.attestation.server.TestDatabases.device;
import static app.attestation.server.TestDatabases.insert;
import static app.attestation.server.TestDatabases.row;
import static app.attestation.server.TestDatabases.with;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** What the account page says about the release a phone started, for its latest check and its history. */
class KnownReleasesTest {
    private static final byte[] FINGERPRINT = bytes(0xa);
    private static final String HASH = "03ECAA3AB78ACB455ED928636450F4427D7AD995698E4597AAD7903052D3CE97";

    @TempDir
    Path dir;

    private SQLiteConnection conn;
    private long user;

    @BeforeEach
    void open() throws Exception {
        conn = TestDatabases.attestation(dir);
        user = insert(conn, "Accounts", account("Alice", 1_000));
    }

    @AfterEach
    void close() {
        conn.close();
    }

    private static JsonObject json(final String json) {
        return Json.createReader(new java.io.ByteArrayInputStream(json.replace('\'', '"')
                .getBytes(StandardCharsets.UTF_8))).readObject();
    }

    private static byte[] diamaneOSKey() throws Exception {
        return BaseEncoding.base16().decode(TrustConfig.get().devices.get(0).verifiedBootKey());
    }

    // One check with these values, as the page gets it: the device and its history have to agree.
    // The boot patch level is none of the release's and changes nothing.
    private JsonObject started(final byte[] key, final byte[] hash, final int vendorPatchLevel) throws Exception {
        insert(conn, "Devices", with(device(FINGERPRINT, user, 3_000), "pinnedVerifiedBootKey", key,
                "verifiedBootHash", hash, "pinnedOsVersion", 170_000, "pinnedOsPatchLevel", 202_612,
                "pinnedVendorPatchLevel", vendorPatchLevel, "pinnedBootPatchLevel", 20_260_101));
        insert(conn, "Attestations", with(attestation(FINGERPRINT, 3_000), "verifiedBootHash", hash,
                "osVersion", 170_000, "osPatchLevel", 202_612, "vendorPatchLevel", vendorPatchLevel,
                "bootPatchLevel", 20_260_101));
        final JsonArray devices = AttestationServer.getDevicesJson(conn, user);
        final JsonArray history = AttestationServer.getAttestationHistoryJson(conn,
                BaseEncoding.base16().encode(FINGERPRINT), user, Long.MAX_VALUE);
        assertEquals(1, devices.size());
        assertEquals(1, history.size());
        final JsonObject started = devices.getJsonObject(0).getJsonObject("startedRelease");
        assertEquals(started, history.getJsonObject(0).getJsonObject("startedRelease"));
        return started;
    }

    @Test
    void knownHash() throws Exception {
        assertEquals(json("{'release': '2026121300', 'status': 'match'}"),
                started(diamaneOSKey(), BaseEncoding.base16().decode(HASH), 20_261_105));
    }

    @Test
    void knownHashWithOtherVersions() throws Exception {
        assertEquals(json("""
                {'release': '2026121300', 'status': 'mismatch', 'expected': {'vendorPatchLevel': 20261105}}"""),
                started(diamaneOSKey(), BaseEncoding.base16().decode(HASH), 20_261_205));
    }

    @Test
    void unknownHash() throws Exception {
        assertEquals(json("{'status': 'unknown'}"), started(diamaneOSKey(), bytes(0x6b), 20_261_105));
    }

    @Test
    void missingHash() throws Exception {
        assertEquals(json("{'status': 'missing'}"), started(diamaneOSKey(), null, 20_261_105));
    }

    @Test
    void emptyHash() throws Exception {
        assertEquals(json("{'status': 'missing'}"), started(diamaneOSKey(), new byte[0], 20_261_105));
    }

    @Test
    void zeroHash() throws Exception {
        assertEquals(json("{'status': 'missing'}"), started(diamaneOSKey(), bytes(0), 20_261_105));
    }

    @Test
    void otherSystemsHaveNone() throws Exception {
        assertEquals(null, started(bytes(0x5a), BaseEncoding.base16().decode(HASH), 20_261_105));
    }

    @Test
    void theOtherValuesStay() throws Exception {
        started(diamaneOSKey(), BaseEncoding.base16().decode(HASH), 20_261_105);
        final Map<String, ?> device = AttestationServer.getDevicesJson(conn, user).getJsonObject(0);
        final Map<String, ?> withoutKey = KnownReleases.addToDevices(Json.createArrayBuilder()
                .add(Json.createObjectBuilder().add("verifiedBootKey", "").add("pinnedSecurityLevel", 1)
                        .add("name", "kept")).build()).getJsonObject(0);
        assertEquals(List.of("verifiedBootKey", "pinnedSecurityLevel", "name"), List.copyOf(withoutKey.keySet()));
        assertEquals(List.of("hasPogoPins", "startedRelease"),
                List.copyOf(device.keySet()).subList(device.size() - 2, device.size()));
    }

    @Test
    void listedReleases() {
        assertFalse(KnownReleases.RELEASES.isEmpty());
        final List<String> numbers = KnownReleases.RELEASES.values().stream().map(r -> r.getString("release")).toList();
        assertEquals(numbers.stream().distinct().sorted().toList(), numbers);
    }

    @Test
    void refusedLists() {
        final String release = "{\"release\": \"2026121300\", \"osVersion\": 170000, \"osPatchLevel\": 202612, "
                + "\"vendorPatchLevel\": 20261105, \"verifiedBootHash\": \"" + HASH + "\"}";
        assertEquals(1, parse("[" + release + "]"));
        for (final String invalid : List.of("[" + release + "," + release + "]",
                "[" + release.replace(HASH, HASH.toLowerCase()) + "]", "[" + release.replace("2026121300", "") + "]",
                "[" + release.replace("vendorPatchLevel", "patchLevel") + "]",
                "[" + release.replace("202612,", "\"202612\",") + "]", "[" + release, "{}")) {
            assertThrows(RuntimeException.class, () -> parse(invalid), invalid);
        }
    }

    @Test
    void aMissingListIsEmpty() {
        assertEquals(Map.of(), KnownReleases.load("no-releases.json"));
    }

    // The server's own start with a broken list: in a new process, since the list is loaded once.
    @Test
    void aBrokenListStopsNothing() throws Exception {
        started(diamaneOSKey(), BaseEncoding.base16().decode(HASH), 20_261_205);
        conn.exec("UPDATE Devices SET failureTimeLast = 4000");
        insert(conn, "EmailAddresses", row("userId", user, "address", "alice@example.com"));
        insert(conn, "Configuration", row("key", "emailLocal", "value", 1));
        insert(conn, "Configuration", row("key", "emailFrom", "value", "alerts@example.com"));
        final Path list = dir.resolve("broken/app/attestation/server/diamaneos-releases.json");
        Files.createDirectories(list.getParent());
        Files.writeString(list, "[{\"release\": \"2026121300\"}]");

        final Process process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "--enable-native-access=ALL-UNNAMED", "-Djava.library.path=" + System.getProperty("java.library.path"),
                "-cp", dir.resolve("broken") + File.pathSeparator + System.getProperty("java.class.path"),
                WithBrokenList.class.getName(), dir.resolve("attestation.db").toString(), Long.toString(user))
                .redirectErrorStream(true).start();
        final String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);
        assertEquals(List.of("devices {\"status\":\"unknown\"}", "history {\"status\":\"unknown\"}",
                "sent Devices provided invalid attestations"),
                output.lines().filter(line -> line.matches("(devices|history|sent) .*")).toList(), output);
        assertEquals(1, output.split("release list not loaded: ", -1).length - 1, output);
        assertFalse(output.contains("release alerts not sent"), output);
    }

    static final class WithBrokenList {
        public static void main(final String[] args) throws Exception {
            final long user = Long.parseLong(args[1]);
            try (final SQLiteConnection conn = AttestationServer.open(new File(args[0]))) {
                System.out.println("devices " + AttestationServer.getDevicesJson(conn, user).getJsonObject(0)
                        .getJsonObject("startedRelease"));
                System.out.println("history " + AttestationServer.getAttestationHistoryJson(conn,
                        BaseEncoding.base16().encode(FINGERPRINT), user, Long.MAX_VALUE).getJsonObject(0)
                        .getJsonObject("startedRelease"));
                final AlertDispatcher dispatcher = new AlertDispatcher() {
                    @Override
                    void send(final Message message) throws MessagingException {
                        System.out.println("sent " + message.getSubject());
                    }
                };
                // just after the check, so that no other alert is due
                dispatcher.dispatch(conn, 100_000_000);
                dispatcher.dispatch(conn, 100_060_000);
            }
        }
    }

    private static int parse(final String json) {
        return KnownReleases.parse(json.getBytes(StandardCharsets.UTF_8)).size();
    }
}
