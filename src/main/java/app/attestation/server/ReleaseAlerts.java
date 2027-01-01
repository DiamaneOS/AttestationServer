package app.attestation.server;

import app.attestation.server.sqlite.SQLiteConnection;
import app.attestation.server.sqlite.SQLiteException;
import app.attestation.server.sqlite.SQLiteStatement;
import com.google.common.collect.ImmutableMap;
import jakarta.json.JsonObject;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

// Finds the phones that started a known release but reported other versions, for the alert by email. It
// reads the stored checks along with the other alerts, so a check never waits for the release list.
final class ReleaseAlerts {
    // checkedId: the last check compared
    // alerted: what the phone reported in the last mismatch alerted, NULL once a check matches
    // heldUntil: no alert before this time
    // A table of its own, so an older server can use the same database.
    static final String CREATE_TABLE = """
            CREATE TABLE IF NOT EXISTS ReleaseAlerts (
                fingerprint BLOB NOT NULL PRIMARY KEY REFERENCES Devices (fingerprint) ON DELETE CASCADE,
                checkedId INTEGER NOT NULL,
                alerted TEXT,
                heldUntil INTEGER NOT NULL
            ) STRICT""";

    private static final Logger logger = Logger.getLogger(ReleaseAlerts.class.getName());
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);

    record State(long checkedId, String alerted) {}

    private record Row(byte[] fingerprint, State state, long heldUntil) {}

    static final class Phone {
        final byte[] fingerprint;
        final long userId;
        final String username;
        final State before;
        State after;
        // The last mismatch not alerted yet, null for none
        String mismatch;

        private Phone(final byte[] fingerprint, final long userId, final String username, final State before) {
            this.fingerprint = fingerprint;
            this.userId = userId;
            this.username = username;
            this.before = before;
            after = before;
        }
    }

    // The rows of alerts that couldn't be stored, by fingerprint. They count like stored ones, so the same email
    // isn't sent again in each round, and are dropped once they are stored. Used by the alert thread only.
    private final Map<ByteBuffer, Row> unstored = new HashMap<>();

    // The phones with new checks. A phone seen here for the first time starts with its latest check.
    // Checks wait while alerts are held, and for accounts without an address.
    List<Phone> compare(final SQLiteConnection conn, final ImmutableMap<String, JsonObject> releases,
            final long now) throws SQLiteException {
        for (final Row row : List.copyOf(unstored.values())) {
            store(conn, row);
        }

        final ArrayList<Phone> phones = new ArrayList<>();
        try (final SQLiteStatement select = conn.prepare("""
                SELECT Devices.fingerprint, Devices.userId, username, hex(pinnedVerifiedBootKey), pinnedSecurityLevel,
                    coalesce(checkedId, (SELECT max(id) - 1 FROM Attestations AS Latest
                        WHERE Latest.fingerprint = Devices.fingerprint)) AS seenId, alerted, Attestations.id, time,
                    hex(Attestations.verifiedBootHash), osVersion, osPatchLevel, vendorPatchLevel
                FROM Devices
                INNER JOIN Accounts ON Accounts.userId = Devices.userId
                LEFT JOIN ReleaseAlerts ON ReleaseAlerts.fingerprint = Devices.fingerprint
                INNER JOIN Attestations ON Attestations.fingerprint = Devices.fingerprint
                WHERE deletionTime IS NULL AND retiredTime IS NULL AND coalesce(heldUntil, 0) <= ?
                AND Attestations.id > min(seenId, ?)
                AND EXISTS (SELECT 1 FROM EmailAddresses WHERE EmailAddresses.userId = Devices.userId)
                ORDER BY Devices.userId, Devices.fingerprint, Attestations.id""")) {
            select.bind(1, now);
            select.bind(2, unstored.values().stream().mapToLong(row -> row.state.checkedId)
                    .min().orElse(Long.MAX_VALUE));
            Phone phone = null;
            while (select.step()) {
                if (!KnownReleases.isDiamaneOS(select.columnString(3), select.columnInt(4))) {
                    continue;
                }
                final byte[] fingerprint = select.columnBlob(0);
                final Row row = unstored.get(ByteBuffer.wrap(fingerprint));
                final State stored = row != null ? row.state :
                        new State(select.columnLong(5), select.columnNull(6) ? null : select.columnString(6));
                if (select.columnLong(7) <= stored.checkedId || row != null && row.heldUntil > now) {
                    continue;
                }
                if (phone == null || !Arrays.equals(phone.fingerprint, fingerprint)) {
                    phone = new Phone(fingerprint, select.columnLong(1), select.columnString(2), stored);
                    phones.add(phone);
                }

                final String hash = select.columnString(9);
                final Map<String, Integer> reported = new HashMap<>();
                for (int i = 0; i < KnownReleases.VALUES.size(); i++) {
                    reported.put(KnownReleases.VALUES.get(i), select.columnInt(10 + i));
                }
                final JsonObject started = KnownReleases.startedRelease(releases, hash, reported::get).build();
                // A release that isn't listed, or no hash, says nothing: no alert, and no good check either.
                String alerted = phone.after.alerted;
                if (started.getString("status").equals("match")) {
                    alerted = null;
                } else if (started.getString("status").equals("mismatch")) {
                    // Without the listed values, so correcting the list never makes an old mismatch a new one
                    final String mismatch = hash + " " + KnownReleases.VALUES.stream().map(reported::get).toList();
                    if (!mismatch.equals(alerted)) {
                        phone.mismatch = describe(select.columnLong(8), started, reported);
                    }
                    alerted = mismatch;
                }
                phone.after = new State(select.columnLong(7), alerted);
            }
        }
        return phones;
    }

    void alerted(final SQLiteConnection conn, final Phone phone, final State state, final long heldUntil) {
        final Row row = new Row(phone.fingerprint, state, heldUntil);
        unstored.put(ByteBuffer.wrap(row.fingerprint), row);
        store(conn, row);
    }

    // Nothing to keep: the next round compares the same checks again if this can't be stored.
    void nothingToAlert(final SQLiteConnection conn, final Phone phone) {
        store(conn, new Row(phone.fingerprint, phone.after, 0));
    }

    private void store(final SQLiteConnection conn, final Row row) {
        // Maintenance can have deleted the phone in the meantime
        try (final SQLiteStatement replace = conn.prepare("""
                INSERT OR REPLACE INTO ReleaseAlerts (fingerprint, checkedId, alerted, heldUntil)
                SELECT fingerprint, ?, ?, ? FROM Devices WHERE fingerprint = ?""")) {
            replace.bind(1, row.state.checkedId);
            replace.bind(2, row.state.alerted);
            replace.bind(3, row.heldUntil);
            replace.bind(4, row.fingerprint);
            replace.step();
            unstored.remove(ByteBuffer.wrap(row.fingerprint));
        } catch (final SQLiteException | RuntimeException e) {
            logger.log(Level.WARNING, "release alert not stored", e);
            OperationalLog.report("release alert not stored", e);
        }
    }

    private static String describe(final long time, final JsonObject started, final Map<String, Integer> reported) {
        final StringBuilder text = new StringBuilder();
        text.append("  Check of ").append(TIME.format(Instant.ofEpochMilli(time))).append("\n");
        text.append("  Started release: DiamaneOS ").append(started.getString("release")).append("\n");
        final JsonObject expected = started.getJsonObject("expected");
        for (final String value : expected.keySet()) {
            final String name = switch (value) {
                case "osVersion" -> "OS version";
                case "osPatchLevel" -> "OS patch level";
                default -> "Vendor patch level";
            };
            text.append("  ").append(name).append(": ").append(format(value, reported.get(value)))
                    .append(" reported, this release has ").append(format(value, expected.getInt(value))).append("\n");
        }
        return text.toString();
    }

    private static String format(final String name, final int value) {
        if (value == 0) {
            return "none";
        }
        if (name.equals("osVersion")) {
            return value / 10000 + "." + value / 100 % 100 + "." + value % 100;
        }
        final String digits = Integer.toString(value);
        return digits.length() < 6 ? digits : digits.substring(0, 4) + "-" + digits.substring(4, 6)
                + (digits.length() >= 8 ? "-" + digits.substring(6, 8) : "");
    }
}
