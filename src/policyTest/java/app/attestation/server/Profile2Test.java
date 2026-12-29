package app.attestation.server;

import app.attestation.server.attestation.ParsedAttestationRecord;
import app.attestation.server.attestation.RootOfTrust;
import app.attestation.server.sqlite.SQLiteConnection;
import app.attestation.server.sqlite.SQLiteStatement;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.google.common.io.BaseEncoding;

import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.util.logging.Level;
import java.util.logging.Logger;

// Trust profile 2 against a real database. Run from an empty working directory.
public final class Profile2Test {
    private static final Cache<ByteBuffer, AttestationProtocol.PendingChallenge> challenges =
            Caffeine.newBuilder().build();
    private static TrustConfig trust;
    private static int passed;

    public static void main(final String[] args) throws Exception {
        Logger.getLogger("").setLevel(Level.OFF);
        if (Files.exists(Path.of("attestation.db"))) {
            throw new AssertionError("run from an empty working directory");
        }
        Profile2Fixture.installManufacturerRoot();
        AttestationServer.setupAttestationDatabase(AttestationServer.ATTESTATION_DATABASE);
        require(userVersion() == 19 && hasColumn("failureAlertReason"), "new databases start at schema 19");
        trust = Profile2Fixture.trust();
        final long alice = account("alice");
        final long bob = account("bob");
        final byte[] release1 = Profile2Fixture.sha256("release 1");
        final byte[] release2 = Profile2Fixture.sha256("release 2");
        final ReleaseList list1 = list(1, Profile2Fixture.release(release1, 202610));
        final ReleaseList list2 = list(2, Profile2Fixture.release(release1, 202610),
                Profile2Fixture.release(release2, 202611));

        // first pairing
        final Profile2Fixture phone = new Profile2Fixture();
        phone.challenge = challenge(alice, 2000);
        final byte[] first = phone.message();
        verify(first, alice, false, list1);
        require(column(phone, "trustProfile") == 2, "profile 2 pinned");
        require(text(phone, "reviewFlags").isEmpty(), "well-formed chain is not flagged");
        rejected("challenge not pending", () -> verify(first, alice, false, list1));

        // a new profile 2 phone waits for the account holder
        require(column(phone, "pending") == 1, "new profile 2 phone pending");
        require(!Profile2Handlers.approveDevice(bob, fingerprint(phone)), "other account cannot approve it");
        require(Profile2Handlers.approveDevice(alice, fingerprint(phone)), "account holder approves it");
        require(column(phone, "pending") == 0, "approved phone is monitored");

        firstPairingRejected("challenge expired", alice, list1, f -> {}, 31000);
        firstPairingRejected("not issued to this account", bob, list1, f -> {}, 1000, alice);
        firstPairingRejected("not issued to this account", alice, list1, f -> {}, 1000, -1);
        firstPairingRejected("not an official release", alice, list1,
                f -> f.bootHash = Profile2Fixture.sha256("unpublished"), 1000);
        firstPairingRejected("do not match official release", alice, list1, f -> f.keyMintVersion = 400, 1000);
        firstPairingRejected("signing key", alice, list1,
                f -> f.signer = Profile2Fixture.sha256("other signer"), 1000);
        firstPairingRejected("requires the DiamaneOS Auditor", alice, list1, f -> {
            f.packageName = "app.attestation.auditor";
            f.signer = BaseEncoding.base16().decode("990E04F0864B19F14F84E0E432F7A393F297AB105A22C1E1B10B442A4A62C42C");
        }, 1000);
        firstPairingRejected("not locked", alice, list1, f -> f.locked = false, 1000);
        firstPairingRejected("invalid verified boot key", alice, list1,
                f -> f.bootKey = Profile2Fixture.sha256("Pixel key"), 1000);
        firstPairingRejected("only trusted by other Auditor debug builds", alice, list1,
                f -> f.packageName = "de.diamaneos.auditor.debug", 1000);

        // later checks need no bound challenge or time limit, only the pinned keys and the list
        phone.nextCheck(challenge(-1, 600000));
        verify(phone.message(), alice, true, list1);
        rejected("wrong userId", () -> {
            phone.nextCheck(challenge(-1, 0));
            verify(phone.message(), bob, true, list1);
        });

        // approved update, then a downgrade and an unpublished build alert
        phone.nextCheck(challenge(-1, 0));
        phone.bootHash = release2;
        phone.osPatchLevel = 202611;
        rejected("not an official release", () -> verify(phone.message(), alice, true, list1));
        require(column(phone, "failureTimeLast") > 0, "unpublished build alerts");
        phone.nextCheck(challenge(-1, 0));
        verify(phone.message(), alice, true, list2);
        require(column(phone, "pinnedOsPatchLevel") == 202611, "approved update accepted");
        phone.nextCheck(challenge(-1, 0));
        phone.bootHash = release1;
        phone.osPatchLevel = 202610;
        clearFailure(phone);
        rejected("OS patch level downgrade", () -> verify(phone.message(), alice, true, list2));
        require(column(phone, "failureTimeLast") > 0, "downgrade alerts");

        // failures found after the report is authenticated alert, a replayed report does not
        phone.bootHash = release2;
        phone.osPatchLevel = 202611;
        phone.nextCheck(challenge(-1, 0));
        final byte[] accepted = phone.message();
        verify(accepted, alice, true, list2);
        clearFailure(phone);
        phone.nextCheck(challenge(-1, 0));
        phone.locked = false;
        rejected("not locked", () -> verify(phone.message(), alice, true, list2));
        require(column(phone, "failureTimeLast") > 0, "unlocked phone alerts");
        phone.locked = true;
        clearFailure(phone);
        rejected("challenge not pending", () -> verify(accepted, alice, true, list2));
        require(column(phone, "failureTimeLast") == 0, "replayed report records nothing");

        // without a loaded release list the server is at fault, so nothing is recorded
        phone.nextCheck(challenge(-1, 0));
        unavailable(phone.message(), alice, true);
        require(column(phone, "failureTimeLast") == 0, "missing list records nothing");
        final Profile2Fixture unlisted = new Profile2Fixture();
        unlisted.challenge = challenge(alice, 1000);
        unavailable(unlisted.message(), alice, false);
        require(!exists(unlisted), "missing list stores no pairing");

        // a different phone cannot take over the pinned record
        final Profile2Fixture other = new Profile2Fixture();
        other.challenge = challenge(alice, 1000);
        other.message();
        other.nextCheck(challenge(-1, 0));
        final byte[] stolen = replaceFingerprint(other.message(), phone);
        rejected("certificate chain mismatch", () -> verify(stolen, alice, true, list2));

        // reset: the new pairing is a new device, the old one is only retired on request
        final Profile2Fixture reset = new Profile2Fixture();
        reset.bootHash = release2;
        reset.osPatchLevel = 202611;
        reset.challenge = challenge(alice, 1000);
        setLastVerified(phone, System.currentTimeMillis() - 13L * 60 * 60 * 1000);
        verify(reset.message(), alice, false, list2);
        require(!retireSuggested(phone), "a pending phone does not replace the old one");
        require(Profile2Handlers.approveDevice(alice, fingerprint(reset)), "new phone approved");
        require(retireSuggested(phone) && !retireSuggested(reset), "old phone suggested for retiring");
        require(!Profile2Handlers.retireDevice(bob, fingerprint(phone)), "other account cannot retire it");
        require(Profile2Handlers.retireDevice(alice, fingerprint(phone)), "account holder retires it");
        require(!retireSuggested(phone), "retired device no longer suggested");
        rejected("device retired", () -> {
            phone.nextCheck(challenge(-1, 0));
            phone.bootHash = release2;
            phone.osPatchLevel = 202611;
            verify(phone.message(), alice, true, list2);
        });

        // the timing heuristic flags but never rejects
        final Profile2Fixture quick = new Profile2Fixture();
        quick.challenge = challenge(bob, 0);
        verify(quick.message(), bob, false, list1);
        require(text(quick, "reviewFlags").equals("fast-response"), "fast response flagged");

        // a leaked subscribe key cannot flood an account with pending phones
        final Profile2Fixture second = new Profile2Fixture();
        second.challenge = challenge(bob, 1000);
        verify(second.message(), bob, false, list1);
        final Profile2Fixture third = new Profile2Fixture();
        third.challenge = challenge(bob, 1000);
        verify(third.message(), bob, false, list1);
        firstPairingRejected("too many phones waiting", bob, list1, f -> {}, 1000);
        require(Profile2Handlers.rejectDevice(bob, fingerprint(third)), "account holder rejects a phone");
        require(!exists(third), "rejected phone removed");
        final Profile2Fixture fourth = new Profile2Fixture();
        fourth.challenge = challenge(bob, 1000);
        verify(fourth.message(), bob, false, list1);
        require(!Profile2Handlers.rejectDevice(bob, fingerprint(phone)), "approved phones cannot be rejected");

        manufacturerRoot(account("erin"), list1);
        failureAlerts(list1);
        migration(list1);
        releaseListStore();
        challengeLimit();
        enrollLink();
        malformedReports(alice, list1);
        malformedRequests(alice);
        System.out.println("Profile 2 server tests: " + passed + " checks passed (software fixtures, no hardware claim).");
    }

    // A phone with a chain to a manufacturer root pairs under profile 1, without the release list,
    // a bound challenge or approval. Its profile 2 pairing keeps verifying until it is retired.
    private static void manufacturerRoot(final long userId, final ReleaseList list) throws Exception {
        final Profile2Fixture old = approved(userId, list);
        final Profile2Fixture phone = Profile2Fixture.manufacturerRooted();
        phone.challenge = challenge(-1, 50000);
        verify(phone.message(), userId, false, null);
        require(column(phone, "trustProfile") == 1 && column(phone, "pending") == 0, "paired under profile 1");
        succeed(old, userId, list);
        phone.nextCheck(challenge(-1, 0));
        verify(phone.message(), userId, true, null);

        setLastVerified(old, column(phone, "verifiedTimeFirst") - 13L * 60 * 60 * 1000);
        require(retireSuggested(old) && !retireSuggested(phone), "replaced pairing suggested for retiring");

        rootedPairingRejected("not verified or self signed", userId,
                f -> f.state = RootOfTrust.VerifiedBootState.UNVERIFIED);
        rootedPairingRejected("not locked", userId, f -> f.locked = false);
        rootedPairingRejected("invalid verified boot key", userId,
                f -> f.state = RootOfTrust.VerifiedBootState.VERIFIED);
        rootedPairingRejected("invalid verified boot key", userId,
                f -> f.bootKey = Profile2Fixture.sha256("other OS key"));
        rootedPairingRejected("attestation security level", userId,
                f -> f.level = ParsedAttestationRecord.SecurityLevel.SOFTWARE);
        // the device has no StrongBox
        rootedPairingRejected("invalid verified boot key", userId,
                f -> f.level = ParsedAttestationRecord.SecurityLevel.STRONG_BOX);
        rootedPairingRejected("missing per-pairing attest key", userId, f -> f.attestKey = false);
        rootedPairingRejected("attestation version", userId, f -> f.attestationVersion = 200);
        rootedPairingRejected("keymaster version", userId, f -> f.keyMintVersion = 200);
        rootedPairingRejected("not a valid key attestation root", userId, f -> f.trustedRoot = false);
    }

    private static void rootedPairingRejected(final String reason, final long userId, final Change change)
            throws Exception {
        final Profile2Fixture fixture = Profile2Fixture.manufacturerRooted();
        change.apply(fixture);
        fixture.challenge = challenge(userId, 1000);
        rejected(reason, () -> verify(fixture.message(), userId, false, null));
        require(!exists(fixture), "rejected pairing stores nothing: " + reason);
    }

    private interface Change {
        void apply(Profile2Fixture fixture);
    }

    private interface Action {
        void run() throws Exception;
    }

    private static void firstPairingRejected(final String reason, final long userId, final ReleaseList list,
            final Change change, final long age) throws Exception {
        firstPairingRejected(reason, userId, list, change, age, userId);
    }

    private static void firstPairingRejected(final String reason, final long userId, final ReleaseList list,
            final Change change, final long age, final long challengeUser) throws Exception {
        final Profile2Fixture fixture = new Profile2Fixture();
        change.apply(fixture);
        fixture.challenge = challenge(challengeUser, age);
        rejected(reason, () -> verify(fixture.message(), userId, false, list));
        require(!exists(fixture), "rejected pairing stores nothing: " + reason);
    }

    private static void verify(final byte[] message, final long userId, final boolean paired,
            final ReleaseList list) throws Exception {
        AttestationProtocol.verifySerialized(message, challenges, userId, paired, trust, list);
        passed++;
    }

    private static void unavailable(final byte[] message, final long userId, final boolean paired)
            throws Exception {
        try {
            AttestationProtocol.verifySerialized(message, challenges, userId, paired, trust, null);
        } catch (final Profile2.ReleaseListUnavailableException e) {
            passed++;
            return;
        }
        throw new AssertionError("expected an unavailable release list");
    }

    private static void rejected(final String reason, final Action action) throws Exception {
        try {
            action.run();
        } catch (final GeneralSecurityException e) {
            require(e.getMessage() != null && e.getMessage().contains(reason),
                    "expected '" + reason + "' but got: " + e.getMessage());
            return;
        }
        throw new AssertionError("accepted, expected rejection: " + reason);
    }

    private static void require(final boolean condition, final String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
        passed++;
    }

    private static byte[] challenge(final long userId, final long ageMs) {
        final byte[] challenge = AttestationProtocol.generateRandomToken();
        challenges.put(ByteBuffer.wrap(challenge),
                new AttestationProtocol.PendingChallenge(System.currentTimeMillis() - ageMs, userId));
        return challenge;
    }

    private static ReleaseList list(final long sequence, final jakarta.json.JsonObject... releases) throws Exception {
        return list(sequence, Profile2Fixture.LIST_SIGNER, releases);
    }

    private static ReleaseList list(final long sequence, final java.security.KeyPair signer,
            final jakarta.json.JsonObject... releases) throws Exception {
        try {
            return ReleaseList.parse(Profile2Fixture.releaseList(signer, sequence, releases),
                    trust.releaseListSigners);
        } catch (final GeneralSecurityException e) {
            // an untrusted list behaves like a missing one
            return null;
        }
    }

    private static long account(final String username) throws Exception {
        final SQLiteConnection conn = AttestationServer.getLocalAttestationConn();
        final SQLiteStatement insert = conn.prepare("""
                INSERT INTO Accounts (username, passwordHash, passwordSalt, subscribeKey, creationTime,
                    loginTime, verifyInterval, alertDelay) VALUES (?, x'00', x'00', x'00', 0, 0, 21600, 172800)""");
        try {
            insert.bind(1, username);
            insert.step();
        } finally {
            insert.close();
        }
        return conn.getLastInsertId();
    }

    private static byte[] fingerprint(final Profile2Fixture fixture) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(fixture.persistentCertificate.getEncoded());
    }

    private static boolean exists(final Profile2Fixture fixture) throws Exception {
        return fixture.persistentCertificate != null && query("1",
                fingerprint(fixture)) != null;
    }

    private static long column(final Profile2Fixture fixture, final String column) throws Exception {
        final Object value = query(column, fingerprint(fixture));
        return value == null ? 0 : (Long) value;
    }

    private static String text(final Profile2Fixture fixture, final String column) throws Exception {
        final Object value = query("coalesce(" + column + ", '')",
                fingerprint(fixture));
        return (String) value;
    }

    private static boolean retireSuggested(final Profile2Fixture fixture) throws Exception {
        final SQLiteConnection conn = AttestationServer.getLocalAttestationConn();
        try (final SQLiteStatement select = conn.prepare("SELECT " + AttestationServer.RETIRE_SUGGESTED
                + " FROM Devices WHERE fingerprint = ?2")) {
            select.bind(1, System.currentTimeMillis());
            select.bind(2, fingerprint(fixture));
            return select.step() && select.columnInt(0) == 1;
        }
    }

    // The value of an expression over the device's row: a Long, a String, a byte[] or null.
    private static Object query(final String expression, final byte[] fingerprint) throws Exception {
        final SQLiteConnection conn = AttestationServer.getLocalAttestationConn();
        try (final SQLiteStatement select = conn.prepare("SELECT typeof(" + expression + "), " + expression +
                " FROM Devices WHERE fingerprint = ?")) {
            select.bind(1, fingerprint);
            if (!select.step()) {
                return null;
            }
            return switch (select.columnString(0)) {
                case "null" -> null;
                case "integer" -> select.columnLong(1);
                case "blob" -> select.columnBlob(1);
                default -> select.columnString(1);
            };
        }
    }

    private static void exec(final String sql, final long value, final byte[] fingerprint) throws Exception {
        final SQLiteStatement update = AttestationServer.getLocalAttestationConn().prepare(sql);
        try {
            update.bind(1, value);
            update.bind(2, fingerprint);
            update.step();
        } finally {
            update.close();
        }
    }

    private static void setLastVerified(final Profile2Fixture fixture, final long time) throws Exception {
        exec("UPDATE Devices SET verifiedTimeLast = ? WHERE fingerprint = ?", time, fingerprint(fixture));
    }

    private static void clearFailure(final Profile2Fixture fixture) throws Exception {
        final SQLiteStatement update = AttestationServer.getLocalAttestationConn().prepare(
                "UPDATE Devices SET failureTimeLast = NULL WHERE fingerprint = ?");
        try {
            update.bind(1, fingerprint(fixture));
            update.step();
        } finally {
            update.close();
        }
    }

    // A report from another phone presented under the pinned phone's identity.
    private static byte[] replaceFingerprint(final byte[] message, final Profile2Fixture pinned) throws Exception {
        final ByteBuffer buffer = ByteBuffer.wrap(message.clone());
        buffer.get();
        final short compressedLength = buffer.getShort();
        buffer.position(buffer.position() + compressedLength);
        buffer.put(fingerprint(pinned));
        return buffer.array();
    }

    private static final long DAY = 24L * 60 * 60 * 1000;
    private static final String FAILURE = "Devices provided invalid attestations";
    private static final String EXPIRY = "Devices failed to provide valid attestations";
    private static final String CAROL = "carol@example.invalid";
    private static final String DAVE = "dave@example.invalid";
    private static String lastAlert;

    // A phone that keeps failing alerts once a day. Expiry alerts and profile 1 keep their rules.
    private static void failureAlerts(final ReleaseList list) throws Exception {
        final long carol = account("carol");
        addEmail(carol, CAROL);
        final Profile2Fixture phone = approved(carol, list);
        final Profile2Fixture other = approved(carol, list);
        final Profile2Fixture quiet = approved(carol, list);
        final AlertDispatcher dispatcher = recordingDispatcher();

        update("UPDATE Devices SET trustProfile = 1, failureTimeLast = 1, failureReason = 'x' WHERE fingerprint = ?",
                other);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "profile 1 device raises no failure alert");

        failUnpublished(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 1, "first failure alerts");
        require(column(quiet, "failureAlertTime") == 0 && column(other, "failureAlertTime") == 0,
                "only the alerted device is marked");
        failUnpublished(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "same failure within a day is throttled");
        require(emails(dispatcher, CAROL, FAILURE, DAY + 60000) == 0, "throttled failure raises no alert later");
        // the alert and the last success a day back, so only the day passing can allow the next alert
        exec("UPDATE Devices SET failureAlertTime = failureAlertTime - ? WHERE fingerprint = ?", DAY, fingerprint(phone));
        setLastVerified(phone, column(phone, "failureAlertTime") - 1);
        failUnpublished(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 1, "phone still failing a day after the alert alerts again");
        failUnpublished(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "and is throttled again");

        succeed(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "success raises no alert");
        failUnpublished(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 1, "failure after a successful check alerts at once");

        failUnlocked(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 1, "different reason alerts at once");
        require(lastAlert.contains("device is not locked"), "alert names the new reason");
        failUnlocked(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "repeated new reason is throttled");
        succeed(phone, carol, list);
        require(emails(dispatcher, CAROL, FAILURE, DAY + 60000) == 0, "recovered phone gets no late alert");

        final long failureAlert = column(phone, "failureAlertTime");
        require(column(phone, "expiredTimeLast") == 0, "failure alerts leave expiry alone");
        setLastVerified(phone, System.currentTimeMillis() - 49L * 60 * 60 * 1000);
        require(emails(dispatcher, CAROL, EXPIRY, 0) == 1, "phone past its alert delay raises an expiry alert");
        require(emails(dispatcher, CAROL, EXPIRY, 0) == 0, "expiry alert throttled");
        exec("UPDATE Devices SET expiredTimeLast = expiredTimeLast - ? WHERE fingerprint = ?", DAY + 1,
                fingerprint(phone));
        require(emails(dispatcher, CAROL, EXPIRY, 0) == 1, "expiry alert again after a day");
        require(column(phone, "failureAlertTime") == failureAlert, "expiry alerts leave failure alerts alone");
        require(column(other, "expiredTimeLast") == 0, "checked phone raises no expiry alert");
    }

    // A schema 18 database gains the alerted reason, filled in where the last failure was alerted.
    private static void migration(final ReleaseList list) throws Exception {
        final long dave = account("dave");
        final Profile2Fixture alerted = approved(dave, list);
        final Profile2Fixture unalerted = approved(dave, list);
        update("UPDATE Devices SET failureTimeLast = 100, failureAlertTime = 200, failureReason = 'old' " +
                "WHERE fingerprint = ?", alerted);
        update("UPDATE Devices SET failureTimeLast = 300, failureAlertTime = 200, failureReason = 'new' " +
                "WHERE fingerprint = ?", unalerted);
        final SQLiteConnection conn = AttestationServer.getLocalAttestationConn();
        conn.exec("ALTER TABLE Devices DROP COLUMN failureAlertReason");
        conn.exec("PRAGMA user_version = 18");
        final long devices = count();
        AttestationServer.setupAttestationDatabase(AttestationServer.ATTESTATION_DATABASE);
        require(userVersion() == 19 && hasColumn("failureAlertReason"), "schema 18 migrates to 19");
        require(text(alerted, "failureAlertReason").equals("old"), "alerted reason filled in");
        require(text(unalerted, "failureAlertReason").isEmpty(), "unalerted failure still alerts");
        require(count() == devices, "migration keeps every device");
        addEmail(dave, DAVE);
        final AlertDispatcher dispatcher = recordingDispatcher();
        require(emails(dispatcher, DAVE, FAILURE, 0) == 1 && lastAlert.contains("  new\n")
                && !lastAlert.contains("  old\n"), "after the migration only the unalerted failure alerts");
    }

    private static void addEmail(final long userId, final String address) throws Exception {
        final SQLiteStatement insert = AttestationServer.getLocalAttestationConn().prepare(
                "INSERT INTO EmailAddresses (userId, address) VALUES (?, ?)");
        try {
            insert.bind(1, userId);
            insert.bind(2, address);
            insert.step();
        } finally {
            insert.close();
        }
    }

    // Reports a fuzzer found: each is refused as invalid, and once a paired phone's report is
    // authenticated its failure is recorded for the alert.
    private static void malformedReports(final long userId, final ReleaseList list) throws Exception {
        final Profile2Fixture malformed = new Profile2Fixture();
        malformed.challenge = challenge(userId, 1000);
        // SEQUENCE { INTEGER 3 }: a key description cut short
        malformed.leafKeyDescription = new byte[]{0x30, 0x03, 0x02, 0x01, 0x03};
        rejected("malformed key attestation extension",
                () -> verify(malformed.message(), userId, false, list));
        require(!exists(malformed), "malformed report stores nothing");

        final Profile2Fixture empty = new Profile2Fixture();
        empty.challenge = challenge(userId, 1000);
        empty.message();
        rejected("empty certificate chain", () -> verify(empty.serialize(AttestationProtocol.encodeChain(
                AttestationProtocol.DEFLATE_DICTIONARY_5, new Certificate[0])), userId, false, list));

        final Profile2Fixture phone = approved(userId, list);
        for (final long version : new long[]{1L << 33, Long.MIN_VALUE + phone.appVersion}) {
            clearFailure(phone);
            phone.nextCheck(challenge(-1, 0));
            phone.appVersion = version;
            rejected("app version out of range", () -> verify(phone.message(), userId, true, list));
            require(column(phone, "failureTimeLast") > 0, "authenticated report with a bad app version alerts");
        }
    }

    // Requests a fuzzer found answered with 500. Each is refused with 400 or 403 and changes nothing.
    private static void malformedRequests(final long userId) throws Exception {
        final byte[] token = AttestationProtocol.generateRandomToken();
        final SQLiteStatement insert = AttestationServer.getLocalAttestationConn().prepare(
                "INSERT INTO Sessions (userId, token, expiryTime) VALUES (?, ?, ?)");
        try {
            insert.bind(1, userId).bind(2, token).bind(3, Long.MAX_VALUE);
            insert.step();
        } finally {
            insert.close();
        }
        final String session = "__Host-Http-session=" + AttestationServer.getLocalAttestationConn().getLastInsertId()
                + "|" + java.util.Base64.getEncoder().encodeToString(token);

        for (final String cookie : new String[]{"__Host-Http-session=x|y", "__Host-Http-session=1|*"}) {
            require(request("AccountHandler", "/api/account", cookie, null, "{}") == 403,
                    "malformed session cookie refused: " + cookie);
        }
        for (final String authorization : new String[]{"Auditor x", "Auditor " + userId + " *"}) {
            require(request("VerifyHandler", "/auditor/verify", null, authorization, "") == 400,
                    "malformed Auditor header refused: " + authorization);
        }
        require(request("AttestationHistoryHandler", "/api/attestation-history.json", session, null,
                "{\"fingerprint\": \"ABC\", \"offsetId\": 1}") == 400, "malformed fingerprint refused in history");
        require(request("DeleteDeviceHandler", "/api/delete-device", session, null,
                "{\"fingerprint\": \"XYZ\"}") == 400, "malformed fingerprint refused in deletion");

        // alerts go out without SMTPUTF8, so an address must be ASCII
        final String configuration = "{\"verifyInterval\": 21600, \"alertDelay\": 172800, \"email\": \"%s\"}";
        require(request("ConfigurationHandler", "/api/configuration", session, null,
                configuration.formatted("al\u00efce@example.com")) == 400, "non-ASCII address refused");
        require(request("ConfigurationHandler", "/api/configuration", session, null,
                configuration.formatted("alice@example.\u4e2d\u56fd")) == 400, "non-ASCII domain refused");
        require(request("ConfigurationHandler", "/api/configuration", session, null,
                configuration.formatted("alice@example.com")) == 200, "ASCII address accepted");

        // one mailbox, checked against the blacklist as alerts would address it
        final var patterns = AttestationServer.class.getDeclaredField("emailBlacklistPatterns");
        patterns.setAccessible(true);
        // the first alternative of each group in the first pattern
        final String blocked = ((String[]) patterns.get(null))[0].replaceAll("\\(([^|)]*)[^)]*\\)", "$1");
        for (final String address : new String[]{"g: alice@example.com, bob@example.com;", "g: " + blocked + ";",
                "Name <" + blocked + ">", blocked.toUpperCase(java.util.Locale.ROOT)}) {
            require(request("ConfigurationHandler", "/api/configuration", session, null,
                    configuration.formatted(address)) == 400, "alert address refused: " + address);
        }
        for (final String address : new String[]{"hello@diamaneos.de", "ATTESTATION@diamaneos.de",
                "security@diamaneos.de", "postmaster@diamaneos.de"}) {
            require(request("ConfigurationHandler", "/api/configuration", session, null,
                    configuration.formatted(address)) == 400, "project mailbox refused: " + address);
        }
        for (final String address : new String[]{"hello2@diamaneos.de", "ahello@diamaneos.de",
                "hello@diamaneos.de.example.com", "hello@diamaneosxde", "contact@diamaneos.de"}) {
            require(request("ConfigurationHandler", "/api/configuration", session, null,
                    configuration.formatted(address)) == 200, "other address accepted: " + address);
        }
        require(request("ConfigurationHandler", "/api/configuration", session, null,
                configuration.formatted("Alice <alice@example.com>")) == 200, "address with a name accepted");
    }

    // Calls a handler directly, as the HTTP server would for a same-origin request.
    private static int request(final String handler, final String path, final String cookie,
            final String authorization, final String body) throws Exception {
        final var constructor = Class.forName("app.attestation.server.AttestationServer$" + handler)
                .getDeclaredConstructor();
        constructor.setAccessible(true);
        final FakeExchange exchange = new FakeExchange("POST", path, java.net.URI.create(path),
                body.getBytes(StandardCharsets.UTF_8));
        if (!path.startsWith("/auditor/")) {
            exchange.header("Origin", "https://" + AttestationServer.DOMAIN);
            exchange.header("Content-Type", "application/json");
            exchange.header("Sec-Fetch-Mode", "same-origin");
            exchange.header("Sec-Fetch-Site", "same-origin");
            exchange.header("Sec-Fetch-Dest", "empty");
        }
        if (cookie != null) {
            exchange.header("Cookie", cookie);
        }
        if (authorization != null) {
            exchange.header("Authorization", authorization);
        }
        ((com.sun.net.httpserver.HttpHandler) constructor.newInstance()).handle(exchange);
        return exchange.status;
    }

    private static Profile2Fixture approved(final long userId, final ReleaseList list) throws Exception {
        final Profile2Fixture fixture = new Profile2Fixture();
        fixture.challenge = challenge(userId, 1000);
        verify(fixture.message(), userId, false, list);
        require(Profile2Handlers.approveDevice(userId, fingerprint(fixture)), "phone approved");
        return fixture;
    }

    private static void succeed(final Profile2Fixture phone, final long userId, final ReleaseList list)
            throws Exception {
        Thread.sleep(2);
        phone.nextCheck(challenge(-1, 0));
        verify(phone.message(), userId, true, list);
    }

    private static void failUnpublished(final Profile2Fixture phone, final long userId, final ReleaseList list)
            throws Exception {
        Thread.sleep(2);
        final byte[] published = phone.bootHash;
        phone.nextCheck(challenge(-1, 0));
        phone.bootHash = Profile2Fixture.sha256("unpublished");
        rejected("not an official release", () -> verify(phone.message(), userId, true, list));
        phone.bootHash = published;
    }

    private static void failUnlocked(final Profile2Fixture phone, final long userId, final ReleaseList list)
            throws Exception {
        Thread.sleep(2);
        phone.nextCheck(challenge(-1, 0));
        phone.locked = false;
        rejected("not locked", () -> verify(phone.message(), userId, true, list));
        phone.locked = true;
    }

    // An alert dispatcher that keeps its emails in RecordingTransport.sent, sending from a local
    // configuration as alerts@example.invalid.
    private static AlertDispatcher recordingDispatcher() throws Exception {
        AttestationServer.getLocalAttestationConn().exec("""
                INSERT OR REPLACE INTO Configuration (key, value) VALUES
                ('emailLocal', 1), ('emailFrom', 'alerts@example.invalid')""");
        return new AlertDispatcher() {
            @Override
            void send(final jakarta.mail.Message message) {
                RecordingTransport.sent.add(message);
            }
        };
    }

    // Runs one round of alerts, offset from now, and counts the emails to one address with this subject.
    // A round ahead of now also runs the other alerts for every account, for example retire suggestions.
    private static int emails(final AlertDispatcher dispatcher, final String address, final String subject,
            final long later) throws Exception {
        RecordingTransport.sent.clear();
        dispatcher.dispatch(AttestationServer.getLocalAttestationConn(), System.currentTimeMillis() + later);
        Thread.sleep(2);
        int count = 0;
        for (final jakarta.mail.Message message : RecordingTransport.sent) {
            if (message.getSubject().startsWith(subject)
                    && message.getAllRecipients()[0].toString().equals(address)) {
                count++;
                lastAlert = (String) message.getContent();
            }
        }
        return count;
    }

    private static void update(final String sql, final Profile2Fixture fixture) throws Exception {
        final SQLiteStatement update = AttestationServer.getLocalAttestationConn().prepare(sql);
        try {
            update.bind(1, fingerprint(fixture));
            update.step();
        } finally {
            update.close();
        }
    }

    private static long scalar(final String sql) throws Exception {
        final SQLiteStatement select = AttestationServer.getLocalAttestationConn().prepare(sql);
        try {
            select.step();
            return select.columnLong(0);
        } finally {
            select.close();
        }
    }

    private static long userVersion() throws Exception {
        return scalar("PRAGMA user_version");
    }

    private static long count() throws Exception {
        return scalar("SELECT count(*) FROM Devices");
    }

    private static boolean hasColumn(final String column) throws Exception {
        final SQLiteStatement select = AttestationServer.getLocalAttestationConn().prepare(
                "SELECT 1 FROM pragma_table_info('Devices') WHERE name = ?");
        try {
            select.bind(1, column);
            return select.step();
        } finally {
            select.close();
        }
    }

    private static void releaseListStore() throws Exception {
        final Path file = Path.of("releases.json");
        System.setProperty(ReleaseListStore.PATH_PROPERTY, file.toString());
        System.setProperty(TrustConfig.PATH_PROPERTY, "trust.json");
        Files.writeString(Path.of("trust.json"), Json.createObjectBuilder()
                .add("format", TrustConfig.FORMAT).add("version", 1)
                .add("auditorReleaseSigner", BaseEncoding.base16().encode(Profile2Fixture.AUDITOR_SIGNER))
                .add("releaseListSigners", Json.createArrayBuilder().add(java.util.Base64.getEncoder()
                        .encodeToString(Profile2Fixture.LIST_SIGNER.getPublic().getEncoded())))
                .add("devices", Json.createArrayBuilder()).build().toString());
        final byte[] release = Profile2Fixture.sha256("release 1");
        Files.write(file, Profile2Fixture.releaseList(Profile2Fixture.LIST_SIGNER, 5,
                Profile2Fixture.release(release, 202610)));
        ReleaseListStore.refresh();
        require(ReleaseListStore.current().sequence == 5, "published list accepted");
        Files.write(file, Profile2Fixture.releaseList(Profile2Fixture.LIST_SIGNER, 4,
                Profile2Fixture.release(release, 202610)));
        Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 5000));
        ReleaseListStore.refresh();
        require(ReleaseListStore.current().sequence == 5, "older list refused");
        Files.write(file, Profile2Fixture.releaseList(Profile2Fixture.keyPair(), 6,
                Profile2Fixture.release(release, 202610)));
        Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 10000));
        ReleaseListStore.refresh();
        require(ReleaseListStore.current().sequence == 5, "list from an unknown signer refused");

        // a failed load is retried even when the file keeps its time and size
        final byte[] valid = Profile2Fixture.releaseList(Profile2Fixture.LIST_SIGNER, 6,
                Profile2Fixture.release(release, 202610));
        final byte[] broken = valid.clone();
        final int middle = new String(valid, StandardCharsets.UTF_8).indexOf("\"payload\":\"") + 20;
        broken[middle] = (byte) (broken[middle] == 'A' ? 'B' : 'A');
        final java.nio.file.attribute.FileTime time =
                java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 20000);
        Files.write(file, broken);
        Files.setLastModifiedTime(file, time);
        ReleaseListStore.refresh();
        require(ReleaseListStore.current().sequence == 5, "broken list refused");
        Files.write(file, valid);
        Files.setLastModifiedTime(file, time);
        ReleaseListStore.refresh();
        require(ReleaseListStore.current().sequence == 6, "valid list with the same time and size loaded");
    }

    private static void challengeLimit() {
        final long userId = 4242;
        for (int i = 0; i < AttestationServer.MAX_ACCOUNT_CHALLENGES_PER_HOUR; i++) {
            require(AttestationServer.allowAccountChallenge(userId), "challenge within the limit");
        }
        require(!AttestationServer.allowAccountChallenge(userId), "challenge over the limit refused");
    }

    private static void enrollLink() {
        final byte[] key = new byte[32];
        key[0] = (byte) 0xfb;
        final String link = Profile2Handlers.enrollLink(7, key, 21600);
        require(link.startsWith("intent://enroll?account=")
                && link.endsWith("#Intent;scheme=diamaneos-auditor;package=de.diamaneos.auditor;end"),
                "link restricted to Auditor");
        final String account = URLDecoder.decode(link.substring("intent://enroll?account=".length(),
                link.indexOf('#')), StandardCharsets.UTF_8);
        require(account.equals(AttestationServer.DOMAIN + " 7 " + BaseEncoding.base64().encode(key) + " 21600"),
                "link carries the QR code data");
    }
}
