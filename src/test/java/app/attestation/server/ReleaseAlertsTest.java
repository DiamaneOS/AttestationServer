package app.attestation.server;

import app.attestation.server.sqlite.SQLiteConnection;
import com.google.common.collect.ImmutableMap;
import com.google.common.io.BaseEncoding;
import jakarta.json.JsonObject;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import static app.attestation.server.TestDatabases.attestation;
import static app.attestation.server.TestDatabases.bytes;
import static app.attestation.server.TestDatabases.insert;
import static app.attestation.server.TestDatabases.queryLong;
import static app.attestation.server.TestDatabases.queryStrings;
import static app.attestation.server.TestDatabases.row;
import static app.attestation.server.TestDatabases.with;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The alert for a phone that started a listed release but reported other versions. */
class ReleaseAlertsTest {
    private static final long MINUTE = 60 * 1000;
    private static final long HOUR = 60 * MINUTE;
    private static final long DAY = 24 * HOUR;
    private static final String MISMATCH = "Reported versions differ from the started release";
    private static final String FAILURE = "Devices provided invalid attestations";

    // verified boot hashes: two listed releases and one that isn't
    private static final int A = 0xa1;
    private static final int B = 0xb2;
    private static final int UNLISTED = 0xc3;
    private static final int A_LEVEL = 20_261_105;
    private static final int B_LEVEL = 20_261_205;
    private static final int OTHER_LEVEL = 20_260_905;

    @TempDir
    Path dir;

    private SQLiteConnection conn;
    private long now = 1_798_000_000_000L;
    private final List<Message> sent = new ArrayList<>();
    private MessagingException mailFailure;
    private String brokenAddress;
    private Supplier<ImmutableMap<String, JsonObject>> releases = () -> list(A_LEVEL, B_LEVEL);
    private AlertDispatcher dispatcher = new TestDispatcher();

    private class TestDispatcher extends AlertDispatcher {
        @Override
        void send(final Message message) throws MessagingException {
            if (mailFailure != null) {
                throw mailFailure;
            }
            if (message.getAllRecipients()[0].toString().equals(brokenAddress)) {
                throw new IllegalStateException();
            }
            sent.add(message);
        }

        @Override
        ImmutableMap<String, JsonObject> releases() {
            return releases.get();
        }
    }

    @BeforeEach
    void open() throws Exception {
        conn = TestDatabases.attestation(dir);
        insert(conn, "Configuration", row("key", "emailLocal", "value", 1));
        insert(conn, "Configuration", row("key", "emailFrom", "value", "alerts@example.com"));
    }

    @AfterEach
    void close() {
        conn.close();
    }

    private static ImmutableMap<String, JsonObject> list(final int levelOfA, final int levelOfB) {
        final String release = """
                {"release": "%s", "osVersion": 170000, "osPatchLevel": 202612, "vendorPatchLevel": %d,
                "verifiedBootHash": "%s"}""";
        return KnownReleases.parse(("[" + release.formatted("2026120100", levelOfA, hex(A)) + "," +
                release.formatted("2026122000", levelOfB, hex(B)) + "]").getBytes(StandardCharsets.UTF_8));
    }

    private static String hex(final int fill) {
        return BaseEncoding.base16().encode(bytes(fill));
    }

    private long account(final String username, final String... addresses) throws Exception {
        final long userId = insert(conn, "Accounts", TestDatabases.account(username, now));
        for (final String address : addresses) {
            insert(conn, "EmailAddresses", row("userId", userId, "address", address));
        }
        return userId;
    }

    private void phone(final int fingerprint, final long userId) throws Exception {
        phone(fingerprint, userId, BaseEncoding.base16().decode(TrustConfig.get().devices.get(0).verifiedBootKey()));
    }

    private void phone(final int fingerprint, final long userId, final byte[] bootKey) throws Exception {
        insert(conn, "Devices", with(TestDatabases.device(bytes(fingerprint), userId, now),
                "pinnedVerifiedBootKey", bootKey));
    }

    // A check that passed, a minute after the last step
    private void check(final int fingerprint, final byte[] hash, final int vendorPatchLevel) throws Exception {
        now += MINUTE;
        insert(conn, "Attestations", with(attestation(bytes(fingerprint), now), "verifiedBootHash", hash,
                "osVersion", 170_000, "osPatchLevel", 202_612, "vendorPatchLevel", vendorPatchLevel,
                "bootPatchLevel", 20_260_101));
        conn.exec("UPDATE Devices SET verifiedTimeLast = " + now);
    }

    private void check(final int fingerprint, final int hash, final int vendorPatchLevel) throws Exception {
        check(fingerprint, bytes(hash), vendorPatchLevel);
    }

    // One round of the dispatcher: the recipients of the mismatch alerts it sent
    private List<String> alerts() throws Exception {
        sent.clear();
        now += MINUTE;
        dispatcher.dispatch(conn, now);
        return recipients(MISMATCH);
    }

    private List<String> recipients(final String subject) throws Exception {
        final List<String> recipients = new ArrayList<>();
        for (final Message message : sent) {
            if (message.getSubject().equals(subject)) {
                recipients.add(message.getAllRecipients()[0].toString());
            }
        }
        return recipients;
    }

    private String text() throws Exception {
        return (String) sent.getLast().getContent();
    }

    private static final List<String> NONE = List.of();
    private static final List<String> ALICE = List.of("alice@example.com");

    @Test
    void mismatch() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);

        assertEquals(ALICE, alerts());
        assertEquals("""
                This is an alert for the account 'Alice'.

                The following devices passed a check, but reported other versions than those of the release they started:

                * 0101-0101-0101-0101-0101-0101-0101-0101-0101-0101-0101-0101-0101-0101-0101-0101
                  Check of 2026-12-23 04:27 UTC
                  Started release: DiamaneOS 2026120100
                  Vendor patch level: 2026-09-05 reported, this release has 2026-11-05

                The running system of such a device may be compromised. A mistake in this service's list of releases would look the same.

                What to do:

                1. Restart the device, then log in to https://attestation.diamaneos.de/ and look at its next check.
                2. If the versions still differ, write to the address on https://attestation.diamaneos.de/contact and name the release.
                3. To be on the safe side, even if they match again, back up the device, do a factory reset and pair it again.

                This alert is not repeated while the device reports the same versions for the same release.

                If you do not want to receive these alerts and cannot log in to the account,
                email alerts@example.com from the address receiving the alerts.""", text());
    }

    @Test
    void everyDifferentVersionIsNamed() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        insert(conn, "Attestations", with(attestation(bytes(1), now), "verifiedBootHash", bytes(A),
                "osVersion", 160_102, "osPatchLevel", 202_611, "vendorPatchLevel", null));

        assertEquals(ALICE, alerts());
        assertEquals(List.of("  OS version: 16.1.2 reported, this release has 17.0.0",
                "  OS patch level: 2026-11 reported, this release has 2026-12",
                "  Vendor patch level: none reported, this release has 2026-11-05"),
                text().lines().filter(line -> line.contains(" reported, ")).toList());
    }

    @Test
    void matchingVersionsSendNothing() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, A_LEVEL);
        assertEquals(NONE, alerts());
        assertEquals(List.of(), sent);
    }

    @Test
    void theSameMismatchIsAlertedOnce() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
        for (int day = 0; day < 10; day++) {
            now += DAY;
            check(1, A, OTHER_LEVEL);
            assertEquals(NONE, alerts());
        }
    }

    @Test
    void anotherMismatchIsAlertedAfterADay() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
        final long alerted = now;

        check(1, A, OTHER_LEVEL + 100);
        assertEquals(NONE, alerts());
        now = alerted + DAY - 2 * MINUTE;
        assertEquals(NONE, alerts());
        assertEquals(ALICE, alerts());
        assertTrue(text().contains("2026-10-05 reported"), text());
        now += DAY;
        assertEquals(NONE, alerts());
    }

    @Test
    void aMismatchAfterAGoodCheckIsAlertedAgain() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
        now += DAY;
        check(1, A, A_LEVEL);
        assertEquals(NONE, alerts());
        check(1, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
    }

    @Test
    void aMismatchWithinTheDayIsNotLost() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
        check(1, A, A_LEVEL);
        check(1, A, OTHER_LEVEL);
        check(1, A, A_LEVEL);
        assertEquals(NONE, alerts());

        now += DAY;
        assertEquals(ALICE, alerts());
        now += DAY;
        assertEquals(NONE, alerts());
    }

    @Test
    void correctingTheListStopsTheAlerts() throws Exception {
        final long alice = account("Alice", "alice@example.com");
        phone(1, alice);
        releases = () -> list(OTHER_LEVEL, B_LEVEL);
        check(1, A, A_LEVEL);
        assertEquals(ALICE, alerts());
        // a second phone's alert is still waiting for the mail server when the list is corrected
        check(1, A, A_LEVEL);
        mailFailure = new MessagingException("unavailable");
        phone(2, alice);
        check(2, A, A_LEVEL);
        assertEquals(NONE, alerts());
        mailFailure = null;

        releases = () -> list(A_LEVEL, B_LEVEL);
        for (int day = 0; day < 3; day++) {
            now += DAY;
            assertEquals(NONE, alerts());
            check(1, A, A_LEVEL);
            check(2, A, A_LEVEL);
        }

        // a real mismatch alerts again, but not because the list changes once more
        check(1, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
        releases = () -> list(A_LEVEL + 1, B_LEVEL);
        now += DAY;
        check(1, A, OTHER_LEVEL);
        assertEquals(NONE, alerts());
    }

    @Test
    void unlistedAndMissingHashesSendNothing() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, UNLISTED, OTHER_LEVEL);
        assertEquals(NONE, alerts());
        for (final byte[] hash : new byte[][]{null, {}, bytes(0)}) {
            check(1, hash, OTHER_LEVEL);
            assertEquals(NONE, alerts());
        }
        assertEquals(List.of(), sent);
    }

    @Test
    void anUnlistedReleaseIsComparedOnceItIsListed() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        releases = () -> ImmutableMap.of(hex(B), list(A_LEVEL, B_LEVEL).get(hex(B)));
        check(1, A, OTHER_LEVEL);
        assertEquals(NONE, alerts());
        releases = () -> list(A_LEVEL, B_LEVEL);
        check(1, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
    }

    @Test
    void anUnlistedReleaseIsNoGoodCheck() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
        now += DAY;
        check(1, UNLISTED, A_LEVEL);
        check(1, A, OTHER_LEVEL);
        assertEquals(NONE, alerts());
    }

    @Test
    void anAddressAddedLaterGetsWhatTheLatestCheckShows() throws Exception {
        final long alice = account("Alice");
        phone(1, alice);
        phone(2, alice);
        check(1, A, OTHER_LEVEL);
        check(1, A, A_LEVEL);
        check(2, A, OTHER_LEVEL);
        assertEquals(NONE, alerts());
        assertEquals(0, queryLong(conn, "SELECT count(*) FROM ReleaseAlerts"));

        insert(conn, "EmailAddresses", row("userId", alice, "address", "alice@example.com"));
        assertEquals(ALICE, alerts());
        assertEquals(1, text().split("Started release").length - 1, text());
        assertTrue(text().contains("* 0202-"), text());
    }

    @Test
    void severalPhones() throws Exception {
        final long alice = account("Alice", "alice@example.com", "alice@example.org");
        final long bob = account("Bob", "bob@example.com");
        phone(1, alice);
        phone(2, alice);
        phone(3, alice);
        phone(4, bob);
        check(1, A, OTHER_LEVEL);
        check(2, B, OTHER_LEVEL);
        check(3, A, A_LEVEL);
        check(4, A, A_LEVEL);

        assertEquals(List.of("alice@example.com", "alice@example.org"), alerts());
        assertTrue(text().contains("* 0101-") && text().contains("* 0202-") && !text().contains("* 0303-"), text());
        assertTrue(text().indexOf("DiamaneOS 2026120100") < text().indexOf("* 0202-")
                && text().indexOf("* 0202-") < text().indexOf("DiamaneOS 2026122000"), text());

        // the day without another alert counts for each phone on its own
        check(1, A, OTHER_LEVEL + 100);
        check(3, A, OTHER_LEVEL);
        check(4, B, OTHER_LEVEL);
        assertEquals(List.of("alice@example.com", "alice@example.org", "bob@example.com"), alerts());
        assertTrue(text().contains("* 0404-") && !text().contains("* 0303-"), text());
        assertTrue(((String) sent.getFirst().getContent()).contains("* 0303-"));
        assertTrue(!((String) sent.getFirst().getContent()).contains("* 0101-"));
    }

    @Test
    void anUpdateBetweenTwoChecks() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, A_LEVEL);
        check(1, B, B_LEVEL);
        check(1, UNLISTED, 20_270_105);
        assertEquals(NONE, alerts());

        // the old release's versions with the new release, then its own
        phone(2, 1);
        check(2, A, A_LEVEL);
        check(2, B, A_LEVEL);
        assertEquals(ALICE, alerts());
        assertTrue(text().contains("DiamaneOS 2026122000"), text());
        now += DAY;
        check(2, B, B_LEVEL);
        assertEquals(NONE, alerts());

        // a mismatch that stays over an update is a new one for the new release
        phone(3, 1);
        check(3, A, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
        now += DAY;
        check(3, B, OTHER_LEVEL);
        assertEquals(ALICE, alerts());
    }

    @Test
    void aFailedCheckAndAMismatch() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        conn.exec("UPDATE Devices SET failureTimeLast = " + now + ", failureReason = 'device is not locked'");
        assertEquals(ALICE, alerts());
        assertEquals(ALICE, recipients(FAILURE));
        assertEquals(NONE, alerts());
        assertEquals(List.of(), sent);
    }

    @Test
    void retiredAndDeletedPhonesSendNothing() throws Exception {
        final long alice = account("Alice", "alice@example.com");
        phone(1, alice);
        phone(2, alice);
        check(1, A, OTHER_LEVEL);
        check(2, A, OTHER_LEVEL);
        conn.exec("UPDATE Devices SET retiredTime = " + now + " WHERE fingerprint = x'" + hex(1) + "'");
        conn.exec("UPDATE Devices SET deletionTime = " + now + " WHERE fingerprint = x'" + hex(2) + "'");
        assertEquals(NONE, alerts());
    }

    @Test
    void otherSystemsSendNothing() throws Exception {
        phone(1, account("Alice", "alice@example.com"), bytes(0x5a));
        check(1, A, OTHER_LEVEL);
        assertEquals(NONE, alerts());
        assertEquals(0, queryLong(conn, "SELECT count(*) FROM ReleaseAlerts"));
    }

    @Test
    void withoutAListTheChecksWaitAndOtherAlertsGoOut() throws Exception {
        final long alice = account("Alice", "alice@example.com");
        phone(1, alice);
        check(1, A, A_LEVEL);
        assertEquals(NONE, alerts());
        check(1, A, OTHER_LEVEL);
        for (final Supplier<ImmutableMap<String, JsonObject>> broken : List.<Supplier<ImmutableMap<String, JsonObject>>>of(
                ImmutableMap::of, () -> { throw new IllegalStateException(); })) {
            releases = broken;
            conn.exec("UPDATE Devices SET failureAlertTime = NULL, failureTimeLast = " + now);
            assertEquals(NONE, alerts());
            assertEquals(ALICE, recipients(FAILURE));
        }
        check(1, A, A_LEVEL);
        releases = () -> list(A_LEVEL, B_LEVEL);
        assertEquals(ALICE, alerts());
    }

    @Test
    void anAlertWaitsForTheMailServer() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        mailFailure = new MessagingException("unavailable");
        assertEquals(NONE, alerts());
        check(1, A, A_LEVEL);
        mailFailure = null;
        assertEquals(NONE, alerts());
        now += HOUR;
        assertEquals(ALICE, alerts());
        now += DAY;
        assertEquals(NONE, alerts());
    }

    @Test
    void anErrorAtOneAddressDoesNotRepeatTheOthers() throws Exception {
        phone(1, account("Alice", "alice@example.com", "alice@example.org"));
        phone(2, account("Bob", "bob@example.com"));
        check(1, A, OTHER_LEVEL);
        check(2, A, OTHER_LEVEL);
        brokenAddress = "alice@example.org";
        assertEquals(List.of("alice@example.com", "bob@example.com"), alerts());
        for (int round = 0; round < 5; round++) {
            assertEquals(NONE, alerts());
        }
        now += DAY;
        assertEquals(NONE, alerts());
    }

    @Test
    void anErrorAtEveryAddressIsTriedAgainAfterAnHour() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        phone(2, account("Bob", "bob@example.com"));
        check(1, A, OTHER_LEVEL);
        check(2, A, OTHER_LEVEL);
        brokenAddress = "alice@example.com";
        assertEquals(List.of("bob@example.com"), alerts());
        brokenAddress = null;
        assertEquals(NONE, alerts());
        now += HOUR;
        assertEquals(ALICE, alerts());
    }

    private static final String STORE_FAILS = """
            CREATE TRIGGER StoreFails BEFORE INSERT ON ReleaseAlerts
            BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END""";

    private void restartServer() {
        dispatcher = new TestDispatcher();
    }

    @Test
    void anAlertThatCannotBeStoredIsSentOnce() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        conn.exec(STORE_FAILS);
        assertEquals(ALICE, alerts());
        final long alerted = now;
        for (int round = 0; round < 5; round++) {
            assertEquals(NONE, alerts());
        }
        assertEquals(0, queryLong(conn, "SELECT count(*) FROM ReleaseAlerts"));

        // stored as it was sent, so it also holds for a server started later
        conn.exec("DROP TRIGGER StoreFails");
        assertEquals(NONE, alerts());
        assertEquals(alerted + DAY, queryLong(conn, "SELECT heldUntil FROM ReleaseAlerts"));
        restartServer();
        now += DAY;
        check(1, A, OTHER_LEVEL);
        assertEquals(NONE, alerts());
    }

    @Test
    void anAlertDuringALockIsSentOnce() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        conn.exec("PRAGMA busy_timeout = 1");
        try (final SQLiteConnection other = AttestationServer.open(dir.resolve("attestation.db").toFile())) {
            other.exec("BEGIN IMMEDIATE");
            assertEquals(ALICE, alerts());
            for (int round = 0; round < 5; round++) {
                assertEquals(NONE, alerts());
            }
            other.exec("ROLLBACK");
        }
        assertEquals(NONE, alerts());
        assertEquals(1, queryLong(conn, "SELECT count(*) FROM ReleaseAlerts WHERE alerted IS NOT NULL"));
    }

    @Test
    void otherMismatchesAreAlertedWhileNothingCanBeStored() throws Exception {
        final long alice = account("Alice", "alice@example.com");
        phone(1, alice);
        phone(2, account("Bob", "bob@example.com"));
        phone(3, alice);
        check(1, A, OTHER_LEVEL);
        conn.exec(STORE_FAILS);
        assertEquals(ALICE, alerts());

        // another phone, next to one with nothing to alert
        check(2, A, OTHER_LEVEL);
        check(3, A, A_LEVEL);
        assertEquals(List.of("bob@example.com"), alerts());
        assertEquals(NONE, alerts());

        // the same phone: the same again, then another mismatch, which waits for its day as always
        check(1, A, OTHER_LEVEL);
        check(1, A, OTHER_LEVEL + 100);
        check(1, A, A_LEVEL);
        check(3, A, A_LEVEL);
        assertEquals(NONE, alerts());
        now += DAY;
        assertEquals(ALICE, alerts());
        assertTrue(text().contains("2026-10-05 reported") && !text().contains("* 0303-"), text());
        assertEquals(NONE, alerts());

        // the last check was a good one, so the same mismatch is a new one
        now += DAY;
        assertEquals(NONE, alerts());
        check(1, A, OTHER_LEVEL + 100);
        assertEquals(ALICE, alerts());
    }

    @Test
    void aFailedMailThatCannotBeStoredWaitsAnHour() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        conn.exec(STORE_FAILS);
        mailFailure = new MessagingException("unavailable");
        assertEquals(NONE, alerts());
        mailFailure = null;
        assertEquals(NONE, alerts());
        now += HOUR;
        assertEquals(ALICE, alerts());
        assertEquals(NONE, alerts());
    }

    @Test
    void aStoredAlertIsForgotten() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        conn.exec(STORE_FAILS);
        assertEquals(ALICE, alerts());
        conn.exec("DROP TRIGGER StoreFails");
        assertEquals(NONE, alerts());

        // only the table counts again
        conn.exec("DELETE FROM ReleaseAlerts");
        assertEquals(ALICE, alerts());
        conn.exec("DELETE FROM ReleaseAlerts");
        assertEquals(ALICE, alerts());
    }

    @Test
    void theRecordGoesWithThePhone() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, A_LEVEL);
        assertEquals(NONE, alerts());
        assertEquals(1, queryLong(conn, "SELECT count(*) FROM ReleaseAlerts"));
        conn.exec("DELETE FROM Devices");
        assertEquals(0, queryLong(conn, "SELECT count(*) FROM ReleaseAlerts"));
    }

    @Test
    void aDatabaseWithoutTheTableGetsIt() throws Exception {
        phone(1, account("Alice", "alice@example.com"));
        check(1, A, OTHER_LEVEL);
        conn.exec("DROP TABLE ReleaseAlerts");
        AttestationServer.setupAttestationDatabase(dir.resolve("attestation.db").toFile());
        assertEquals(19, queryLong(conn, "PRAGMA user_version"));
        assertEquals(ALICE, alerts());
        assertEquals(List.of("fingerprint", "checkedId", "alerted", "heldUntil"),
                queryStrings(conn, "SELECT name FROM pragma_table_info('ReleaseAlerts')"));
    }
}
