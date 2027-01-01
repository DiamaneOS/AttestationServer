package app.attestation.server;

import app.attestation.server.sqlite.SQLiteConnection;
import app.attestation.server.sqlite.SQLiteException;
import app.attestation.server.sqlite.SQLiteStatement;
import com.google.common.collect.ImmutableMap;
import com.google.common.io.BaseEncoding;
import jakarta.json.JsonObject;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.PasswordAuthentication;
import jakarta.mail.Session;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;

import java.io.UnsupportedEncodingException;
import java.util.ArrayList;
import java.util.Properties;
import java.util.logging.Level;
import java.util.logging.Logger;

import static app.attestation.server.SyslogLevel.CRIT;

class AlertDispatcher implements Runnable {
    private static final String EMAIL_DISPLAY_NAME = "DiamaneOS Attestation";
    private static final long WAIT_MS = 60 * 1000;
    private static final int TIMEOUT_MS = 30 * 1000;
    private static final long ALERT_THROTTLE_MS = 24 * 60 * 60 * 1000;
    private static final long RELEASE_ALERT_RETRY_MS = 60 * 60 * 1000;

    // Split displayed fingerprint into groups of 4 characters
    private static final int FINGERPRINT_SPLIT_INTERVAL = 4;

    private static final Logger logger = Logger.getLogger(AlertDispatcher.class.getName());

    private final ReleaseAlerts releaseAlerts = new ReleaseAlerts();

    private record Account(long userId, String username, int alertDelay) {}

    private static void appendFingerprint(final StringBuilder builder, final byte[] fingerprint) {
        builder.append("* ");
        final String encoded = BaseEncoding.base16().encode(fingerprint);
        for (int i = 0; i < encoded.length(); i += FINGERPRINT_SPLIT_INTERVAL) {
            builder.append(encoded, i, Math.min(encoded.length(), i + FINGERPRINT_SPLIT_INTERVAL));
            if (i + FINGERPRINT_SPLIT_INTERVAL < encoded.length()) {
                builder.append("-");
            }
        }
        builder.append("\n");
    }

    // Asks once per device whether a phone that stopped checking in was reset, after a newer device
    // joined the same account. Retiring stays an explicit choice in the web interface.
    private void sendRetireSuggestions(final SQLiteConnection conn, final Session session, final String emailFrom,
            final long now, final SQLiteStatement selectEmails) throws SQLiteException {
        final java.util.LinkedHashMap<Long, String> usernames = new java.util.LinkedHashMap<>();
        final java.util.LinkedHashMap<Long, StringBuilder> devices = new java.util.LinkedHashMap<>();
        final ArrayList<byte[]> fingerprints = new ArrayList<>();
        try (final SQLiteStatement selectRetireSuggestions = conn.prepare("""
                SELECT Devices.userId, username, fingerprint FROM Devices
                INNER JOIN Accounts ON Accounts.userId = Devices.userId
                WHERE retireSuggestedTime IS NULL AND\s""" + AttestationServer.RETIRE_SUGGESTED)) {
            selectRetireSuggestions.bind(1, now);
            while (selectRetireSuggestions.step()) {
                final long userId = selectRetireSuggestions.columnLong(0);
                usernames.put(userId, selectRetireSuggestions.columnString(1));
                final byte[] fingerprint = selectRetireSuggestions.columnBlob(2);
                fingerprints.add(fingerprint);
                appendFingerprint(devices.computeIfAbsent(userId, k -> new StringBuilder()), fingerprint);
            }
        }

        for (final var entry : devices.entrySet()) {
            final ArrayList<String> addresses = new ArrayList<>();
            selectEmails.bind(1, entry.getKey());
            while (selectEmails.step()) {
                addresses.add(selectEmails.columnString(0));
            }
            selectEmails.reset();
            for (final String address : addresses) {
                try {
                    final Message message = new MimeMessage(session);
                    message.setFrom(new InternetAddress(emailFrom, EMAIL_DISPLAY_NAME));
                    message.setRecipients(Message.RecipientType.TO, InternetAddress.parse(address));
                    message.setSubject("Was the old phone reset?");
                    message.setText("This is a message for the account '" + usernames.get(entry.getKey()) + "'.\n\n" +
                            "A new device started checking in after these devices stopped:\n\n" +
                            entry.getValue() + "\nWas the old phone reset? Retire it.\n\n" +
                            "Log in to https://" + AttestationServer.DOMAIN + "/ and select Retire on the old device. " +
                            "It stops raising alerts, and its record and history are kept until 90 days after its last successful check.\n\n" +
                            "If you do not want to receive these emails and cannot log in to the account,\nemail " +
                            emailFrom + " from the address receiving them.");
                    send(message);
                } catch (final MessagingException | UnsupportedEncodingException e) {
                    logger.log(Level.WARNING, "email error", e);
                    OperationalLog.report("alert email not sent", e);
                }
            }
        }

        try (final SQLiteStatement updateRetireSuggested = conn.prepare(
                "UPDATE Devices SET retireSuggestedTime = ? WHERE fingerprint = ?")) {
            for (final byte[] fingerprint : fingerprints) {
                updateRetireSuggested.bind(1, now);
                updateRetireSuggested.bind(2, fingerprint);
                updateRetireSuggested.step();
                updateRetireSuggested.reset();
            }
        }
    }

    ImmutableMap<String, JsonObject> releases() {
        return KnownReleases.RELEASES;
    }

    // One alert for each new mismatch between the started release and the reported versions, at most one per
    // device in ALERT_THROTTLE_MS. Runs last and keeps its errors to itself, so the other alerts go out.
    private void sendReleaseAlerts(final SQLiteConnection conn, final Session session, final String emailFrom,
            final long now, final SQLiteStatement selectEmails) {
        try {
            final ImmutableMap<String, JsonObject> releases = releases();
            if (releases.isEmpty()) {
                // The list could not be loaded, so the checks wait for the next one.
                return;
            }

            final java.util.LinkedHashMap<Long, ArrayList<ReleaseAlerts.Phone>> accounts = new java.util.LinkedHashMap<>();
            for (final ReleaseAlerts.Phone phone : releaseAlerts.compare(conn, releases, now)) {
                if (phone.mismatch == null) {
                    releaseAlerts.nothingToAlert(conn, phone);
                } else {
                    accounts.computeIfAbsent(phone.userId, k -> new ArrayList<>()).add(phone);
                }
            }

            for (final ArrayList<ReleaseAlerts.Phone> phones : accounts.values()) {
                final StringBuilder devices = new StringBuilder();
                for (final ReleaseAlerts.Phone phone : phones) {
                    appendFingerprint(devices, phone.fingerprint);
                    devices.append(phone.mismatch).append("\n");
                }

                final ArrayList<String> addresses = new ArrayList<>();
                selectEmails.bind(1, phones.getFirst().userId);
                while (selectEmails.step()) {
                    addresses.add(selectEmails.columnString(0));
                }
                selectEmails.reset();

                boolean sent = false;
                for (final String address : addresses) {
                    try {
                        final Message message = new MimeMessage(session);
                        message.setFrom(new InternetAddress(emailFrom, EMAIL_DISPLAY_NAME));
                        message.setRecipients(Message.RecipientType.TO, InternetAddress.parse(address));
                        message.setSubject("Reported versions differ from the started release");
                        message.setText("This is an alert for the account '" + phones.getFirst().username + "'.\n\n" +
                                "The following devices passed a check, but reported other versions than those of the release they started:\n\n" +
                                devices +
                                "The running system of such a device may be compromised. A mistake in this service's list of releases would look the same.\n\n" +
                                "What to do:\n\n" +
                                "1. Restart the device, then log in to https://" + AttestationServer.DOMAIN + "/ and look at its next check.\n" +
                                "2. If the versions still differ, write to the address on https://" + AttestationServer.DOMAIN + "/contact and name the release.\n" +
                                "3. To be on the safe side, even if they match again, back up the device, do a factory reset and pair it again.\n\n" +
                                "This alert is not repeated while the device reports the same versions for the same release.\n\n" +
                                "If you do not want to receive these alerts and cannot log in to the account,\nemail " +
                                emailFrom + " from the address receiving the alerts.");
                        send(message);
                        sent = true;
                    } catch (final MessagingException | UnsupportedEncodingException | RuntimeException e) {
                        logger.log(Level.WARNING, "email error", e);
                        OperationalLog.report("alert email not sent", e);
                    }
                }

                // Nothing else repeats this alert, so if no email went out it stays due and is tried again.
                for (final ReleaseAlerts.Phone phone : phones) {
                    releaseAlerts.alerted(conn, phone, sent ? phone.after : phone.before,
                            now + (sent ? ALERT_THROTTLE_MS : RELEASE_ALERT_RETRY_MS));
                }
            }
        } catch (final SQLiteException | RuntimeException e) {
            logger.log(Level.WARNING, "release alerts not sent", e);
            OperationalLog.report("release alerts not sent", e);
        }
    }

    // At most one alert per device in ALERT_THROTTLE_MS, whatever the reasons and the checks in between.
    // The phone sends both, so neither may shorten the time. A failure within it is alerted afterwards.
    // The parameter is the latest time of the last alert.
    private static final String FAILURE_ALERT_DUE = """
            deletionTime IS NULL AND retiredTime IS NULL
            AND failureTimeLast > coalesce(failureAlertTime, 0)
            AND coalesce(failureAlertTime, 0) <= ?""";

    @Override
    public void run() {
        try (final SQLiteConnection conn = AttestationServer.open(AttestationServer.ATTESTATION_DATABASE)) {
            while (true) {
                Thread.sleep(WAIT_MS);
                logger.info("dispatching alerts");

                try {
                    dispatch(conn, System.currentTimeMillis());
                } catch (final SQLiteException e) {
                    logger.log(Level.WARNING, "database error", e);
                    OperationalLog.report("alerts not dispatched", e);
                }

                logger.info("dispatching alerts completed");
            }
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (final SQLiteException e) {
            logger.log(CRIT, "database error, cannot set up AlertDispatcher thread", e);
        }
    }

    void send(final Message message) throws MessagingException {
        Transport.send(message);
    }

    void dispatch(final SQLiteConnection conn, final long now) throws SQLiteException {
        final int emailLocal;
        final String emailUsername;
        final String emailPassword;
        final String emailHost;
        final String emailPort;
        final String emailFrom;
        try (final SQLiteStatement selectConfiguration = conn.prepare("""
                SELECT
                (SELECT value FROM Configuration WHERE key = 'emailLocal'),
                (SELECT value FROM Configuration WHERE key = 'emailUsername'),
                (SELECT value FROM Configuration WHERE key = 'emailPassword'),
                (SELECT value FROM Configuration WHERE key = 'emailHost'),
                (SELECT value FROM Configuration WHERE key = 'emailPort'),
                (SELECT value FROM Configuration WHERE key = 'emailFrom')""")) {
            selectConfiguration.step();
            emailLocal = selectConfiguration.columnInt(0);
            emailUsername = selectConfiguration.columnString(1);
            emailPassword = selectConfiguration.columnString(2);
            emailHost = selectConfiguration.columnString(3);
            emailPort = selectConfiguration.columnString(4);
            emailFrom = selectConfiguration.columnString(5);
        }

        final Session session;
        if (emailLocal == 1) {
            if (emailFrom == null) {
                logger.warning("missing configuration for sending alert emails");
                OperationalLog.report("alert email configuration missing", null);
                return;
            }
            final Properties props = new Properties();
            props.put("mail.from", emailFrom);
            props.put("mail.smtp.connectiontimeout", Integer.toString(TIMEOUT_MS));
            props.put("mail.smtp.timeout", Integer.toString(TIMEOUT_MS));
            props.put("mail.smtp.writetimeout", Integer.toString(TIMEOUT_MS));
            session = Session.getInstance(props);
        } else {
            if (emailUsername == null || emailPassword == null || emailHost == null || emailPort == null || emailFrom == null) {
                logger.warning("missing configuration for sending alert emails");
                OperationalLog.report("alert email configuration missing", null);
                return;
            }

            final Properties props = new Properties();
            props.put("mail.from", emailFrom);
            props.put("mail.transport.protocol.rfc822", "smtps");
            props.put("mail.smtps.auth", true);
            props.put("mail.smtps.host", emailHost);
            props.put("mail.smtps.port", emailPort);
            props.put("mail.smtps.ssl.checkserveridentity", true);
            props.put("mail.smtps.ssl.protocols", "TLSv1.3");
            props.put("mail.smtps.connectiontimeout", Integer.toString(TIMEOUT_MS));
            props.put("mail.smtps.timeout", Integer.toString(TIMEOUT_MS));
            props.put("mail.smtps.writetimeout", Integer.toString(TIMEOUT_MS));

            session = Session.getInstance(props,
                    new jakarta.mail.Authenticator() {
                        protected PasswordAuthentication getPasswordAuthentication() {
                            return new PasswordAuthentication(emailUsername, emailPassword);
                        }
                    });
        }

        final ArrayList<Account> accountsForExpiryAlert = new ArrayList<>();
        try (final SQLiteStatement selectAccountsForExpiryAlert = conn.prepare("""
                SELECT userId, username, alertDelay FROM Accounts
                WHERE (SELECT 1 FROM Devices WHERE userId = Accounts.userID
                    AND verifiedTimeLast < ? - alertDelay * 1000 AND deletionTime is NULL
                    AND retiredTime IS NULL
                    AND (expiredTimeLast IS NULL OR expiredTimeLast < ?))""")) {
            selectAccountsForExpiryAlert.bind(1, now);
            selectAccountsForExpiryAlert.bind(2, now - ALERT_THROTTLE_MS);
            while (selectAccountsForExpiryAlert.step()) {
                accountsForExpiryAlert.add(new Account(
                        selectAccountsForExpiryAlert.columnLong(0),
                        selectAccountsForExpiryAlert.columnString(1),
                        selectAccountsForExpiryAlert.columnInt(2)));
            }
        }

        try (final SQLiteStatement selectExpired = conn.prepare("""
                    SELECT fingerprint FROM Devices
                    WHERE userId = ? AND verifiedTimeLast < ? AND deletionTime IS NULL
                    AND retiredTime IS NULL""");
                final SQLiteStatement updateExpired = conn.prepare(
                    "UPDATE Devices SET expiredTimeLast = ? WHERE fingerprint = ?");
                final SQLiteStatement selectFailed = conn.prepare("""
                    SELECT fingerprint, failureReason FROM Devices
                    WHERE userId = ? AND\s""" + FAILURE_ALERT_DUE);
                // Only DiamaneOS phones record failures, so other phones raise the same alerts as upstream.
                final SQLiteStatement selectAccountsForFailureAlert = conn.prepare("""
                    SELECT userId, username, alertDelay FROM Accounts
                    WHERE EXISTS (SELECT 1 FROM Devices WHERE userId = Accounts.userId AND\s""" +
                    FAILURE_ALERT_DUE + ")");
                final SQLiteStatement updateFailureAlert = conn.prepare(
                    "UPDATE Devices SET failureAlertTime = ? WHERE fingerprint = ?");
                final SQLiteStatement selectEmails = conn.prepare("SELECT address FROM EmailAddresses WHERE userId = ?")) {
            for (final Account account : accountsForExpiryAlert) {
                final ArrayList<byte[]> expiredFingerprints = new ArrayList<>();
                final StringBuilder expired = new StringBuilder();
                selectExpired.bind(1, account.userId);
                selectExpired.bind(2, now - account.alertDelay * 1000);
                while (selectExpired.step()) {
                    final byte[] fingerprint = selectExpired.columnBlob(0);
                    expiredFingerprints.add(fingerprint);
                    appendFingerprint(expired, fingerprint);
                }
                selectExpired.reset();

                if (expiredFingerprints.isEmpty()) {
                    continue;
                }

                final ArrayList<String> addresses = new ArrayList<>();
                selectEmails.bind(1, account.userId);
                while (selectEmails.step()) {
                    addresses.add(selectEmails.columnString(0));
                }
                selectEmails.reset();

                for (final String address : addresses) {
                    logger.info("sending expiry email to " + address + " for account " + account.userId);
                    try {
                        final Message message = new MimeMessage(session);
                        message.setFrom(new InternetAddress(emailFrom, EMAIL_DISPLAY_NAME));
                        message.setRecipients(Message.RecipientType.TO,
                                InternetAddress.parse(address));
                        message.setSubject(
                                "Devices failed to provide valid attestations within " +
                                account.alertDelay / 60 / 60 + " hours");
                        message.setText("This is an alert for the account '" + account.username + "'.\n\n" +
                                "The following devices have failed to provide valid attestations before the expiry time:\n\n" +
                                expired + "\nLog in to https://" + AttestationServer.DOMAIN + "/ for more information.\n\n" +
                                "If you do not want to receive these alerts and cannot log in to the account,\nemail " + emailFrom + " from the address receiving the alerts.");

                        send(message);

                        for (final byte[] fingerprint : expiredFingerprints) {
                            updateExpired.bind(1, now);
                            updateExpired.bind(2, fingerprint);
                            updateExpired.step();
                            updateExpired.reset();
                        }
                    } catch (final MessagingException | UnsupportedEncodingException e) {
                        logger.log(Level.WARNING, "email error", e);
                        OperationalLog.report("alert email not sent", e);
                    }
                }
            }

            final ArrayList<Account> accountsForFailureAlert = new ArrayList<>();
            selectAccountsForFailureAlert.bind(1, now - ALERT_THROTTLE_MS);
            while (selectAccountsForFailureAlert.step()) {
                accountsForFailureAlert.add(new Account(
                        selectAccountsForFailureAlert.columnLong(0),
                        selectAccountsForFailureAlert.columnString(1),
                        selectAccountsForFailureAlert.columnInt(2)));
            }
            selectAccountsForFailureAlert.reset();

            record Failure(byte[] fingerprint, String reason) {}
            for (final Account account : accountsForFailureAlert) {
                final StringBuilder failed = new StringBuilder();
                final ArrayList<Failure> failures = new ArrayList<>();
                selectFailed.bind(1, account.userId);
                selectFailed.bind(2, now - ALERT_THROTTLE_MS);
                while (selectFailed.step()) {
                    final Failure failure = new Failure(selectFailed.columnBlob(0),
                            selectFailed.columnNull(1) ? null : selectFailed.columnString(1));
                    failures.add(failure);
                    appendFingerprint(failed, failure.fingerprint);
                    if (failure.reason != null) {
                        failed.append("  ").append(failure.reason).append("\n");
                    }
                }
                selectFailed.reset();

                if (failures.isEmpty()) {
                    continue;
                }

                final ArrayList<String> addresses = new ArrayList<>();
                selectEmails.bind(1, account.userId);
                while (selectEmails.step()) {
                    addresses.add(selectEmails.columnString(0));
                }
                selectEmails.reset();

                for (final String address : addresses) {
                    logger.info("sending failure email to " + address + " for account " + account.userId);
                    try {
                        final Message message = new MimeMessage(session);
                        message.setFrom(new InternetAddress(emailFrom, EMAIL_DISPLAY_NAME));
                        message.setRecipients(Message.RecipientType.TO,
                                InternetAddress.parse(address));
                        message.setSubject("Devices provided invalid attestations");
                        message.setText("This is an alert for the account '" + account.username + "'.\n\n" +
                                "The following devices have provided invalid attestations:\n\n" +
                                failed + "\nLog in to https://" + AttestationServer.DOMAIN + "/ for more information.\n\n" +
                                "If you do not want to receive these alerts and cannot log in to the account,\nemail " + emailFrom + " from the address receiving the alerts");

                        send(message);
                    } catch (final MessagingException | UnsupportedEncodingException e) {
                        logger.log(Level.WARNING, "email error", e);
                        OperationalLog.report("alert email not sent", e);
                    }
                }

                // Only the devices in this alert.
                for (final Failure failure : failures) {
                    updateFailureAlert.bind(1, now);
                    updateFailureAlert.bind(2, failure.fingerprint);
                    updateFailureAlert.step();
                    updateFailureAlert.reset();
                }
            }

            sendRetireSuggestions(conn, session, emailFrom, now, selectEmails);
            sendReleaseAlerts(conn, session, emailFrom, now, selectEmails);
        }
    }
}
