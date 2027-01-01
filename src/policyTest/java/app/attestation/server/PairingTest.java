package app.attestation.server;

import app.attestation.server.attestation.ParsedAttestationRecord;
import app.attestation.server.attestation.RootOfTrust;
import app.attestation.server.sqlite.SQLiteConnection;
import app.attestation.server.sqlite.SQLiteStatement;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.google.common.io.BaseEncoding;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;

import java.io.File;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

// Pairings, later checks, retiring and alerts against a real database. Run from an empty working
// directory, with "new" for an empty database or "stored" for one an earlier version made.
public final class PairingTest {
    private static final String INVALID_ROOT = "root certificate is not a valid key attestation root";
    private static final Cache<ByteBuffer, Boolean> challenges = Caffeine.newBuilder().build();
    private static final List<String> journal = new ArrayList<>();
    private static TrustConfig trust;
    private static int passed;

    public static void main(final String[] args) throws Exception {
        Logger.getLogger("").setLevel(Level.OFF);
        recordJournal();
        if (Files.exists(Path.of("attestation.db"))) {
            throw new AssertionError("run from an empty working directory");
        }
        PhoneFixture.installGoogleRoot();
        Files.write(Path.of("trust.json"), PhoneFixture.trustJson());
        System.setProperty(TrustConfig.PATH_PROPERTY, "trust.json");
        trust = TrustConfig.get();
        if (args[0].equals("stored")) {
            storedDatabase();
        } else {
            AttestationServer.setupAttestationDatabase(AttestationServer.ATTESTATION_DATABASE);
        }

        final long alice = account("alice");
        final long bob = account("bob");
        pairing(alice, bob);
        refusedPairings(alice);
        invalidRoot(account("frank"));
        listedPhones(account("erin"));
        startedReleases(account("heidi"));
        releaseAlerts();
        failureAlerts();
        failureReasons(account("grace"));
        requests(alice);
        enrollLink();
        malformedReports(alice);
        malformedRequests(alice);
        require(journal.equals(List.of("check refused: " + INVALID_ROOT)),
                "the journal names the refusal once an hour, and nothing else: " + journal);
        System.out.println("Pairing tests, " + args[0] + " database: " + passed +
                " checks passed (software fixtures, no hardware claim).");
    }

    // Keeps the lines that would reach the journal.
    private static void recordJournal() {
        final Logger logger = Logger.getLogger("app.attestation");
        logger.setLevel(SyslogLevel.CRIT);
        logger.setUseParentHandlers(false);
        logger.addHandler(new java.util.logging.Handler() {
            @Override
            public void publish(final java.util.logging.LogRecord record) {
                journal.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        });
    }

    private static final String STORED_ALICE = "SELECT userId FROM Accounts WHERE username = 'fuzzalice'";

    // A database an earlier version made, with an approved and a pending phone paired without a trusted
    // root and a normal one. Starting on it retires the first two and changes nothing else.
    private static void storedDatabase() throws Exception {
        final File file = AttestationServer.ATTESTATION_DATABASE;
        final List<String> before;
        try (final SQLiteConnection conn = AttestationServer.open(file)) {
            conn.exec(new String(PairingTest.class.getResourceAsStream("schema-19.sql").readAllBytes(),
                    StandardCharsets.UTF_8));
            before = contents(conn);
        }
        final long started = System.currentTimeMillis();
        AttestationServer.setupAttestationDatabase(file);
        final List<String> after;
        try (final SQLiteConnection conn = AttestationServer.open(file)) {
            require(scalar(conn, "SELECT count(*) FROM Devices WHERE trustProfile = 2 AND retiredTime >= " + started) == 2,
                    "phones without a trusted root are retired");
            after = contents(conn);
            conn.exec("VACUUM INTO 'later.db'");
        }
        require(before.size() == 14 && before.equals(after), "every other value stays");
        Thread.sleep(2);
        final long retired;
        try (final SQLiteConnection conn = AttestationServer.open(file)) {
            retired = scalar(conn, "SELECT sum(retiredTime) FROM Devices");
        }
        AttestationServer.setupAttestationDatabase(file);

        try (final SQLiteConnection conn = AttestationServer.open(file)) {
            require(scalar(conn, "SELECT sum(retiredTime) FROM Devices") == retired, "a second start changes nothing");
            final JsonArray devices = AttestationServer.getDevicesJson(conn, scalar(conn, STORED_ALICE));
            require(devices.size() == 3, "the account page lists every phone");
            for (final JsonObject device : devices.getValuesAs(JsonObject.class)) {
                final boolean normal = scalar(conn, "SELECT trustProfile FROM Devices WHERE hex(fingerprint) = '" +
                        device.getString("fingerprint") + "'") == 1;
                require(device.containsKey("invalidRoot") != normal && device.containsKey("retiredTime") != normal,
                        "only the normal phone shows as verified");
            }
        }

        // the alerts and the daily maintenance of the following 100 days
        try (final SQLiteConnection conn = AttestationServer.open(new File("later.db"))) {
            final List<String> old = new ArrayList<>();
            try (final SQLiteStatement select = conn.prepare("SELECT hex(fingerprint) FROM Devices WHERE trustProfile = 2")) {
                while (select.step()) {
                    old.add(select.columnString(0));
                }
            }
            final long last = scalar(conn, "SELECT max(verifiedTimeLast) FROM Devices");
            final AlertDispatcher dispatcher = recordingDispatcher(conn);
            RecordingTransport.sent.clear();
            for (int day = 0; day < 100; day++) {
                dispatcher.dispatch(conn, last + day * (DAY + 1));
                Maintenance.maintain(null, conn, last + day * (DAY + 1));
                if (day == 89) {
                    require(scalar(conn, "SELECT count(*) FROM Devices") == 3, "records stay for 90 days");
                }
            }
            require(scalar(conn, "SELECT count(*) FROM Devices") == 0, "then they expire");
            // the normal phone stopped checking in too, which shows that alerts went out
            require(RecordingTransport.sent.size() > 80, "a normal phone that stopped raises alerts");
            for (final jakarta.mail.Message message : RecordingTransport.sent) {
                final String text = ((String) message.getContent()).replace("-", "");
                require(old.stream().noneMatch(text::contains), "a retired phone is in no alert");
            }
        }
    }

    // Every row of every table, without the time a phone was retired.
    private static List<String> contents(final SQLiteConnection conn) throws Exception {
        final List<String> rows = new ArrayList<>();
        for (final String table : List.of("Configuration", "Accounts", "EmailAddresses", "Sessions", "Devices",
                "Attestations")) {
            final List<String> columns = new ArrayList<>();
            try (final SQLiteStatement select = conn.prepare("SELECT name FROM pragma_table_info(?)")) {
                select.bind(1, table);
                while (select.step()) {
                    if (!select.columnString(0).equals("retiredTime")) {
                        columns.add("quote(" + select.columnString(0) + ")");
                    }
                }
            }
            try (final SQLiteStatement select = conn.prepare("SELECT " + String.join(" || ',' || ", columns) +
                    " FROM " + table + " ORDER BY 1")) {
                while (select.step()) {
                    rows.add(table + " " + select.columnString(0));
                }
            }
        }
        return rows;
    }

    private static void pairing(final long alice, final long bob) throws Exception {
        final PhoneFixture phone = new PhoneFixture();
        phone.challenge = challenge();
        final byte[] first = phone.message();
        verify(first, alice, false);
        rejected("challenge not pending", () -> verify(first, alice, false));

        phone.nextCheck(challenge());
        verify(phone.message(), alice, true);
        rejected("wrong userId", () -> {
            phone.nextCheck(challenge());
            verify(phone.message(), bob, true);
        });

        // an update is accepted, a downgrade alerts
        phone.nextCheck(challenge());
        phone.bootHash = PhoneFixture.sha256("release 2");
        phone.osPatchLevel = 202611;
        verify(phone.message(), alice, true);
        require(column(phone, "pinnedOsPatchLevel") == 202611, "update accepted");
        phone.nextCheck(challenge());
        phone.osPatchLevel = 202610;
        rejected("OS patch level downgrade", () -> verify(phone.message(), alice, true));
        require(column(phone, "failureTimeLast") > 0, "downgrade alerts");
        phone.osPatchLevel = 202611;

        // failures found after the report is authenticated alert, a replayed report does not
        phone.nextCheck(challenge());
        final byte[] accepted = phone.message();
        verify(accepted, alice, true);
        clearFailure(phone);
        phone.nextCheck(challenge());
        phone.locked = false;
        rejected("not locked", () -> verify(phone.message(), alice, true));
        require(column(phone, "failureTimeLast") > 0, "unlocked phone alerts");
        phone.locked = true;
        clearFailure(phone);
        rejected("challenge not pending", () -> verify(accepted, alice, true));
        require(column(phone, "failureTimeLast") == 0, "replayed report records nothing");

        // a different phone cannot take over the pinned record
        final PhoneFixture other = new PhoneFixture();
        other.challenge = challenge();
        other.message();
        other.nextCheck(challenge());
        final byte[] stolen = replaceFingerprint(other.message(), phone);
        rejected("certificate chain mismatch", () -> verify(stolen, alice, true));
        require(column(phone, "failureTimeLast") == 0, "a report the phone did not sign records nothing");

        // reset: the new pairing is a new device, the old one is only retired on request
        final PhoneFixture reset = new PhoneFixture();
        reset.challenge = challenge();
        setLastVerified(phone, System.currentTimeMillis() - 13L * 60 * 60 * 1000);
        verify(reset.message(), alice, false);
        require(retireSuggested(phone) && !retireSuggested(reset), "old phone suggested for retiring");
        require(!DiamaneOSHandlers.retireDevice(bob, fingerprint(phone)), "other account cannot retire it");
        require(DiamaneOSHandlers.retireDevice(alice, fingerprint(phone)), "account holder retires it");
        require(!retireSuggested(phone), "retired device no longer suggested");
        rejected("device retired", () -> {
            phone.nextCheck(challenge());
            verify(phone.message(), alice, true);
        });
    }

    private static void refusedPairings(final long userId) throws Exception {
        pairingRejected("signing key", userId, f -> f.signer = PhoneFixture.sha256("other signer"));
        pairingRejected("signing key", userId, f -> f.signer = new byte[0]);
        pairingRejected("signing key", userId, f -> f.signer = Arrays.copyOf(f.signer, 31));
        pairingRejected("signing key", userId, f -> f.packageName = "app.attestation.auditor");
        final TrustConfig unsigned = TrustConfig.parse(new String(PhoneFixture.trustJson(), StandardCharsets.UTF_8)
                .replace(trust.auditorReleaseSigner, "").getBytes(StandardCharsets.UTF_8));
        final PhoneFixture fixture = new PhoneFixture();
        fixture.signer = new byte[0];
        fixture.challenge = challenge();
        rejected("signing key", () -> AttestationProtocol.verifySerialized(fixture.message(), challenges, userId,
                false, unsigned));
        pairingRejected("only trusted by other Auditor debug builds", userId,
                f -> f.packageName = "de.diamaneos.auditor.debug");
        pairingRejected("not verified or self signed", userId, f -> f.state = RootOfTrust.VerifiedBootState.UNVERIFIED);
        pairingRejected("not locked", userId, f -> f.locked = false);
        pairingRejected("invalid verified boot key", userId, f -> f.state = RootOfTrust.VerifiedBootState.VERIFIED);
        pairingRejected("invalid verified boot key", userId, f -> f.bootKey = PhoneFixture.sha256("other OS key"));
        pairingRejected("attestation security level", userId,
                f -> f.level = ParsedAttestationRecord.SecurityLevel.SOFTWARE);
        // the device has no StrongBox
        pairingRejected("invalid verified boot key", userId,
                f -> f.level = ParsedAttestationRecord.SecurityLevel.STRONG_BOX);
        pairingRejected("missing per-pairing attest key", userId, f -> f.attestKey = false);
        pairingRejected("attestation version", userId, f -> f.attestationVersion = 200);
        pairingRejected("keymaster version", userId, f -> f.keyMintVersion = 200);
        pairingRejected(INVALID_ROOT, userId, f -> f.trustedRoot = false);
    }

    private static void pairingRejected(final String reason, final long userId, final Change change)
            throws Exception {
        final PhoneFixture fixture = new PhoneFixture();
        change.apply(fixture);
        fixture.challenge = challenge();
        rejected(reason, () -> verify(fixture.message(), userId, false));
        require(!exists(fixture), "rejected pairing stores nothing: " + reason);
    }

    // A phone that made its own root cannot pair. One an earlier version paired cannot check in, retired
    // or not.
    private static void invalidRoot(final long userId) throws Exception {
        final PhoneFixture fresh = PhoneFixture.ownRoot();
        fresh.challenge = challenge();
        rejected(INVALID_ROOT, () -> verify(fresh.message(), userId, false));
        require(!exists(fresh), "refused pairing stores nothing");

        final PhoneFixture phone = pairedWithOwnRoot(userId);
        final long lastVerified = column(phone, "verifiedTimeLast");
        phone.nextCheck(challenge());
        rejected(INVALID_ROOT, () -> verify(phone.message(), userId, true));
        require(DiamaneOSHandlers.retireDevice(userId, fingerprint(phone)), "phone retired");
        phone.nextCheck(challenge());
        rejected(INVALID_ROOT, () -> verify(phone.message(), userId, true));
        require(column(phone, "verifiedTimeLast") == lastVerified, "refused checks verify nothing");
        final JsonObject device = AttestationServer.getDevicesJson(AttestationServer.getLocalAttestationConn(), userId)
                .getJsonObject(0);
        require(device.getBoolean("invalidRoot") && device.getString("failureReason").equals(INVALID_ROOT),
                "the account page names the reason");
    }

    // Puts a phone with its own root where a normal one was paired, since no check accepts it.
    private static PhoneFixture pairedWithOwnRoot(final long userId) throws Exception {
        final PhoneFixture normal = paired(userId);
        final PhoneFixture phone = PhoneFixture.ownRoot();
        phone.challenge = challenge();
        final Certificate[] chain = phone.chain();
        final SQLiteConnection conn = AttestationServer.getLocalAttestationConn();
        update("DELETE FROM Attestations WHERE fingerprint = ?", normal);
        try (final SQLiteStatement update = conn.prepare(
                "UPDATE Devices SET fingerprint = ?, pinnedCertificates = ? WHERE fingerprint = ?")) {
            update.bind(1, fingerprint(phone));
            update.bind(2, AttestationProtocol.encodeChain(AttestationProtocol.DEFLATE_DICTIONARY_4, chain));
            update.bind(3, fingerprint(normal));
            update.step();
        }
        return phone;
    }

    // The verified boot hash names the release on the account page. Whatever it says, the check passes.
    private static void startedReleases(final long userId) throws Exception {
        final PhoneFixture phone = pairedOnListedRelease(userId);
        require(startedRelease(userId).equals("match"), "a listed release with its own versions matches");

        phone.vendorPatchLevel = 20261205;
        startedRelease(phone, userId, "mismatch");
        phone.bootHash = PhoneFixture.sha256("release after the list");
        startedRelease(phone, userId, "unknown");
        phone.bootHash = new byte[32];
        startedRelease(phone, userId, "missing");
        phone.bootHash = new byte[0];
        startedRelease(phone, userId, "missing");
        require(column(phone, "failureTimeLast") == 0, "none of them counts as a failed check");

        // without the field the report is malformed, as upstream has it
        phone.bootHash = null;
        phone.nextCheck(challenge());
        final long lastVerified = column(phone, "verifiedTimeLast");
        boolean refused = false;
        try {
            verify(phone.message(), userId, true);
        } catch (final GeneralSecurityException e) {
            refused = true;
        }
        require(refused && column(phone, "verifiedTimeLast") == lastVerified, "a report without the field is refused");

        final List<String> history = AttestationServer.getAttestationHistoryJson(AttestationServer.getLocalAttestationConn(),
                BaseEncoding.base16().encode(fingerprint(phone)), userId, Long.MAX_VALUE).getValuesAs(JsonObject.class)
                .stream().map(check -> check.getJsonObject("startedRelease").getString("status")).toList();
        require(history.equals(List.of("missing", "missing", "unknown", "mismatch", "match")),
                "the history has the release of every check: " + history);
    }

    private static void startedRelease(final PhoneFixture phone, final long userId, final String status) throws Exception {
        phone.nextCheck(challenge());
        verify(phone.message(), userId, true);
        require(startedRelease(userId).equals(status), "a later check passes and shows as " + status);
    }

    private static String startedRelease(final long userId) throws Exception {
        return AttestationServer.getDevicesJson(AttestationServer.getLocalAttestationConn(), userId).getJsonObject(0)
                .getJsonObject("startedRelease").getString("status");
    }

    // Phones on upstream's lists pair and check in with StrongBox, and record no failures.
    private static void listedPhones(final long userId) throws Exception {
        final PhoneFixture stock = PhoneFixture.listed(
                AttestationProtocol.fingerprintsStrongBoxStock.keySet().asList().getLast(),
                RootOfTrust.VerifiedBootState.VERIFIED);
        final PhoneFixture grapheneos = PhoneFixture.listed(
                AttestationProtocol.fingerprintsStrongBoxNonStock.keySet().asList().getLast(),
                RootOfTrust.VerifiedBootState.SELF_SIGNED);
        for (final PhoneFixture phone : List.of(stock, grapheneos)) {
            phone.challenge = challenge();
            verify(phone.message(), userId, false);
            require(column(phone, "pinnedAppVariant") == 3, "GrapheneOS's Auditor keeps its own variant");
            succeed(phone, userId);
            failUnlocked(phone, userId);
            require(query("failureTimeLast", fingerprint(phone)) == null, "listed phone records no failure");
            succeed(phone, userId);

            final PhoneFixture tee = PhoneFixture.listed(BaseEncoding.base16().encode(phone.bootKey), phone.state);
            tee.level = ParsedAttestationRecord.SecurityLevel.TRUSTED_ENVIRONMENT;
            tee.challenge = challenge();
            rejected("new pairing without StrongBox", () -> verify(tee.message(), userId, false));
            final PhoneFixture ownRoot = PhoneFixture.listed(BaseEncoding.base16().encode(phone.bootKey), phone.state);
            ownRoot.intermediate = null;
            ownRoot.challenge = challenge();
            rejected(INVALID_ROOT, () -> verify(ownRoot.message(), userId, false));
            require(!exists(tee) && !exists(ownRoot), "refused pairings store nothing");
        }
    }

    // The way of a report through both handlers. A phone that made its own root is answered 400, which
    // Auditor takes as a refusal, for a first and for a later check.
    private static void requests(final long userId) throws Exception {
        final PhoneFixture normal = new PhoneFixture();
        require(check(normal, userId, false) == 200, "phone paired through the handlers");
        require(check(normal, userId, true) == 200, "later check through the handlers");
        require(check(PhoneFixture.ownRoot(), userId, false) == 400, "first check refused");
        require(check(pairedWithOwnRoot(userId), userId, true) == 400, "later check refused");
    }

    private static int check(final PhoneFixture phone, final long userId, final boolean paired) throws Exception {
        final String authorization = "Auditor " + userId + (paired ? "" : " AA==");
        // Auditor can name the account when it asks for the challenge of a first check
        final FakeExchange challenge = exchange("ChallengeHandler", "/auditor/challenge", null, authorization,
                new byte[0]);
        require(challenge.status == 200, "challenge issued");
        final byte[] message = challenge.response.toByteArray();
        final byte[] token = Arrays.copyOfRange(message, message.length - AttestationProtocol.RANDOM_TOKEN_LENGTH,
                message.length);
        if (paired) {
            phone.nextCheck(token);
        } else {
            phone.challenge = token;
        }
        return exchange("VerifyHandler", "/auditor/verify", null, authorization, phone.message()).status;
    }

    private interface Change {
        void apply(PhoneFixture fixture);
    }

    private interface Action {
        void run() throws Exception;
    }

    private static void verify(final byte[] message, final long userId, final boolean paired) throws Exception {
        AttestationProtocol.verifySerialized(message, challenges, userId, paired, trust);
        passed++;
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

    private static byte[] challenge() {
        final byte[] challenge = AttestationProtocol.generateRandomToken();
        challenges.put(ByteBuffer.wrap(challenge), true);
        return challenge;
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

    private static byte[] fingerprint(final PhoneFixture fixture) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(fixture.persistentCertificate.getEncoded());
    }

    private static boolean exists(final PhoneFixture fixture) throws Exception {
        return fixture.persistentCertificate != null && query("1",
                fingerprint(fixture)) != null;
    }

    private static long column(final PhoneFixture fixture, final String column) throws Exception {
        final Object value = query(column, fingerprint(fixture));
        return value == null ? 0 : (Long) value;
    }

    private static boolean retireSuggested(final PhoneFixture fixture) throws Exception {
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

    private static void setLastVerified(final PhoneFixture fixture, final long time) throws Exception {
        exec("UPDATE Devices SET verifiedTimeLast = ? WHERE fingerprint = ?", time, fingerprint(fixture));
    }

    private static void clearFailure(final PhoneFixture fixture) throws Exception {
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
    private static byte[] replaceFingerprint(final byte[] message, final PhoneFixture pinned) throws Exception {
        final ByteBuffer buffer = ByteBuffer.wrap(message.clone());
        buffer.get();
        final short compressedLength = buffer.getShort();
        buffer.position(buffer.position() + compressedLength);
        buffer.put(fingerprint(pinned));
        return buffer.array();
    }

    // A paired phone that started release 2026121300 and reports its versions
    private static PhoneFixture pairedOnListedRelease(final long userId) throws Exception {
        final PhoneFixture phone = new PhoneFixture();
        phone.bootHash = BaseEncoding.base16().decode("03ECAA3AB78ACB455ED928636450F4427D7AD995698E4597AAD7903052D3CE97");
        phone.osPatchLevel = 202612;
        phone.vendorPatchLevel = 20261105;
        phone.bootPatchLevel = 20261205;
        phone.challenge = challenge();
        verify(phone.message(), userId, false);
        return phone;
    }

    // A check whose versions differ from the started release passes and is alerted once.
    private static void releaseAlerts() throws Exception {
        final long ivan = account("ivan");
        addEmail(ivan, IVAN);
        final PhoneFixture phone = pairedOnListedRelease(ivan);
        final AlertDispatcher dispatcher = recordingDispatcher(AttestationServer.getLocalAttestationConn());
        require(emails(dispatcher, IVAN, MISMATCH, 0) == 0, "the release's own versions raise no alert");

        phone.vendorPatchLevel = 20261205;
        succeed(phone, ivan);
        require(emails(dispatcher, IVAN, MISMATCH, 0) == 1, "other versions raise an alert");
        require(lastAlert.contains("DiamaneOS 2026121300\n  Vendor patch level: 2026-12-05 reported, this release has 2026-11-05"),
                "the alert names the release and what differs");
        succeed(phone, ivan);
        require(emails(dispatcher, IVAN, MISMATCH, 2 * DAY) == 0, "the same mismatch raises no second alert");

        phone.bootHash = PhoneFixture.sha256("release after the list");
        phone.osPatchLevel++;
        succeed(phone, ivan);
        require(emails(dispatcher, IVAN, MISMATCH, 2 * DAY) == 0, "an unlisted release raises no alert");
        require(column(phone, "failureTimeLast") == 0, "none of them counts as a failed check");
    }

    private static final long DAY = 24L * 60 * 60 * 1000;
    private static final String FAILURE = "Devices provided invalid attestations";
    private static final String EXPIRY = "Devices failed to provide valid attestations";
    private static final String MISMATCH = "Reported versions differ from the started release";
    private static final String CAROL = "carol@example.invalid";
    private static final String IVAN = "ivan@example.invalid";
    private static String lastAlert;

    // A phone that keeps failing alerts once a day. Expiry alerts keep their rules.
    private static void failureAlerts() throws Exception {
        final long carol = account("carol");
        addEmail(carol, CAROL);
        final PhoneFixture phone = paired(carol);
        final PhoneFixture quiet = paired(carol);
        final AlertDispatcher dispatcher = recordingDispatcher(AttestationServer.getLocalAttestationConn());

        failDowngrade(phone, carol);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 1, "first failure alerts");
        require(lastAlert.contains("OS patch level downgrade"), "alert names the reason");
        require(column(quiet, "failureAlertTime") == 0, "only the alerted device is marked");
        failDowngrade(phone, carol);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "same failure within a day is throttled");
        // neither another reason nor a successful check in between allows a second alert that day
        for (int round = 0; round < 3; round++) {
            failUnlocked(phone, carol);
            require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "another reason within a day is throttled");
            require(reason(phone).equals("device is not locked"), "the account page has the latest reason");
            succeed(phone, carol);
            failDowngrade(phone, carol);
            require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "failure after a successful check is throttled");
        }
        failUnlocked(quiet, carol);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 1, "another device alerts at once");
        require(lastAlert.contains("device is not locked") && !lastAlert.contains("OS patch level downgrade"),
                "the alert names only that device");
        failDowngrade(quiet, carol);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "and is throttled on its own");
        succeed(quiet, carol);

        // a day after the alert, the failures held back until then, also of a phone that recovered
        succeed(phone, carol);
        require(emails(dispatcher, CAROL, FAILURE, DAY - 60000) == 0, "held back for the whole day");
        require(emails(dispatcher, CAROL, FAILURE, DAY + 60000) == 1, "failure held back alerts a day later");
        require(lastAlert.split("OS patch level downgrade", -1).length == 3, "that alert names both devices");
        for (final PhoneFixture alerted : List.of(phone, quiet)) {
            exec("UPDATE Devices SET failureAlertTime = failureAlertTime - ? WHERE fingerprint = ?", DAY,
                    fingerprint(alerted));
        }
        require(emails(dispatcher, CAROL, FAILURE, DAY + 120000) == 0, "and only once");

        failDowngrade(phone, carol);
        exec("UPDATE Devices SET failureAlertTime = ? WHERE fingerprint = ?",
                System.currentTimeMillis() - DAY, fingerprint(phone));
        require(emails(dispatcher, CAROL, FAILURE, 0) == 1, "phone still failing a day after the alert alerts again");
        failUnlocked(phone, carol);
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "and is throttled again");
        succeed(phone, carol);

        final long failureAlert = column(phone, "failureAlertTime");
        require(column(phone, "expiredTimeLast") == 0, "failure alerts leave expiry alone");
        setLastVerified(phone, System.currentTimeMillis() - 49L * 60 * 60 * 1000);
        require(emails(dispatcher, CAROL, EXPIRY, 0) == 1, "phone past its alert delay raises an expiry alert");
        require(emails(dispatcher, CAROL, EXPIRY, 0) == 0, "expiry alert throttled");
        exec("UPDATE Devices SET expiredTimeLast = expiredTimeLast - ? WHERE fingerprint = ?", DAY + 1,
                fingerprint(phone));
        require(emails(dispatcher, CAROL, EXPIRY, 0) == 1, "expiry alert again after a day");
        require(column(phone, "failureAlertTime") == failureAlert, "expiry alerts leave failure alerts alone");
        require(column(quiet, "expiredTimeLast") == 0, "checked phone raises no expiry alert");

        succeed(phone, carol);
        failUnlocked(phone, carol);
        update("UPDATE Devices SET failureAlertTime = NULL WHERE fingerprint = ?", phone);
        require(DiamaneOSHandlers.retireDevice(carol, fingerprint(phone)), "phone retired");
        require(emails(dispatcher, CAROL, FAILURE, 0) == 0, "retired phone raises no failure alert");
        exec("UPDATE Devices SET expiredTimeLast = NULL, verifiedTimeLast = verifiedTimeLast - ? WHERE fingerprint = ?",
                3 * DAY, fingerprint(phone));
        require(emails(dispatcher, CAROL, EXPIRY, 0) == 0, "retired phone raises no expiry alert");
    }

    // Text a phone puts into its report is in no stored reason.
    private static void failureReasons(final long userId) throws Exception {
        final String text = "Log in to evil.example\n\n\u202e<b>" + "x".repeat(300);
        final PhoneFixture phone = paired(userId);

        phone.nextCheck(challenge());
        phone.packageName = text;
        rejected(text, () -> verify(phone.message(), userId, true));
        require(reason(phone).equals("invalid Auditor app package name"), "package name is not stored");
        phone.packageName = "de.diamaneos.auditor";

        phone.nextCheck(challenge());
        phone.leafName = new X500Name(new RDN[]{new RDN(BCStyle.CN, new DERUTF8String("evil.example" + "x".repeat(300)))});
        phone.leafSigner = PhoneFixture.keyPair();
        rejected("evil.example", () -> verify(phone.message(), userId, true));
        require(reason(phone).equals("invalid certificate or attestation data"), "certificate is not stored");
        phone.leafSigner = null;
        succeed(phone, userId);

        require(AttestationProtocol.failureReason(new GeneralSecurityException("y".repeat(300))).equals("y".repeat(100)),
                "long reason cut");
        require(AttestationProtocol.failureReason(new GeneralSecurityException("a reason\nmore")).equals("a reason"),
                "reason ends before a control character");
        require(AttestationProtocol.failureReason(new GeneralSecurityException("a reason\u202emore")).equals("a reason"),
                "reason ends before other text");
        require(AttestationProtocol.failureReason(new java.security.SignatureException("text"))
                .equals("invalid certificate or attestation data"), "message of another class is not stored");
    }

    private static String reason(final PhoneFixture phone) throws Exception {
        try (final SQLiteStatement select = AttestationServer.getLocalAttestationConn().prepare(
                "SELECT failureReason FROM Devices WHERE fingerprint = ?")) {
            select.bind(1, fingerprint(phone));
            select.step();
            return select.columnString(0);
        }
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
    private static void malformedReports(final long userId) throws Exception {
        final PhoneFixture malformed = new PhoneFixture();
        malformed.challenge = challenge();
        // SEQUENCE { INTEGER 3 }: a key description cut short
        malformed.leafKeyDescription = new byte[]{0x30, 0x03, 0x02, 0x01, 0x03};
        rejected("malformed key attestation extension",
                () -> verify(malformed.message(), userId, false));
        require(!exists(malformed), "malformed report stores nothing");

        final PhoneFixture empty = new PhoneFixture();
        empty.challenge = challenge();
        empty.message();
        rejected("empty certificate chain", () -> verify(empty.serialize(AttestationProtocol.encodeChain(
                AttestationProtocol.DEFLATE_DICTIONARY_5, new Certificate[0])), userId, false));

        final PhoneFixture phone = paired(userId);
        for (final long version : new long[]{1L << 33, Long.MIN_VALUE + phone.appVersion}) {
            clearFailure(phone);
            phone.nextCheck(challenge());
            phone.appVersion = version;
            rejected("app version out of range", () -> verify(phone.message(), userId, true));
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
        return exchange(handler, path, cookie, authorization, body.getBytes(StandardCharsets.UTF_8)).status;
    }

    private static FakeExchange exchange(final String handler, final String path, final String cookie,
            final String authorization, final byte[] body) throws Exception {
        final var constructor = Class.forName("app.attestation.server.AttestationServer$" + handler)
                .getDeclaredConstructor();
        constructor.setAccessible(true);
        final FakeExchange exchange = new FakeExchange("POST", path, java.net.URI.create(path), body);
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
        return exchange;
    }

    private static PhoneFixture paired(final long userId) throws Exception {
        final PhoneFixture fixture = new PhoneFixture();
        fixture.challenge = challenge();
        verify(fixture.message(), userId, false);
        return fixture;
    }

    private static void succeed(final PhoneFixture phone, final long userId) throws Exception {
        Thread.sleep(2);
        phone.nextCheck(challenge());
        verify(phone.message(), userId, true);
    }

    private static void failDowngrade(final PhoneFixture phone, final long userId) throws Exception {
        Thread.sleep(2);
        phone.nextCheck(challenge());
        phone.osPatchLevel--;
        rejected("OS patch level downgrade", () -> verify(phone.message(), userId, true));
        phone.osPatchLevel++;
    }

    private static void failUnlocked(final PhoneFixture phone, final long userId) throws Exception {
        Thread.sleep(2);
        phone.nextCheck(challenge());
        phone.locked = false;
        rejected("not locked", () -> verify(phone.message(), userId, true));
        phone.locked = true;
    }

    // An alert dispatcher that keeps its emails in RecordingTransport.sent, sending from a local
    // configuration as alerts@example.invalid.
    private static AlertDispatcher recordingDispatcher(final SQLiteConnection conn) throws Exception {
        conn.exec("""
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

    private static void update(final String sql, final PhoneFixture fixture) throws Exception {
        final SQLiteStatement update = AttestationServer.getLocalAttestationConn().prepare(sql);
        try {
            update.bind(1, fingerprint(fixture));
            update.step();
        } finally {
            update.close();
        }
    }

    private static long scalar(final SQLiteConnection conn, final String sql) throws Exception {
        try (final SQLiteStatement select = conn.prepare(sql)) {
            select.step();
            return select.columnLong(0);
        }
    }

    private static void enrollLink() {
        final byte[] key = new byte[32];
        key[0] = (byte) 0xfb;
        final String link = DiamaneOSHandlers.enrollLink(7, key, 21600);
        require(link.startsWith("intent://enroll?account=")
                && link.endsWith("#Intent;scheme=diamaneos-auditor;package=de.diamaneos.auditor;end"),
                "link restricted to Auditor");
        final String account = URLDecoder.decode(link.substring("intent://enroll?account=".length(),
                link.indexOf('#')), StandardCharsets.UTF_8);
        require(account.equals(AttestationServer.DOMAIN + " 7 " + BaseEncoding.base64().encode(key) + " 21600"),
                "link carries the QR code data");
    }
}
