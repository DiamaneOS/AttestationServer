package app.attestation.server;

import app.attestation.server.AttestationServer.Account;
import app.attestation.server.sqlite.SQLiteConnection;
import app.attestation.server.sqlite.SQLiteException;
import app.attestation.server.sqlite.SQLiteStatement;
import com.google.common.io.BaseEncoding;
import com.sun.net.httpserver.HttpExchange;
import jakarta.json.JsonException;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonReader;
import jakarta.json.JsonWriter;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.logging.Level;
import java.util.logging.Logger;

import static app.attestation.server.AttestationServer.DOMAIN;
import static app.attestation.server.AttestationServer.getLocalAttestationConn;
import static app.attestation.server.AttestationServer.verifySession;

// The account page handlers upstream does not have. Each one is registered in AttestationServer with
// one createContext line.
class DiamaneOSHandlers {
    private static final Logger logger = Logger.getLogger(AttestationServer.class.getName());

    static class RetireDeviceHandler extends AttestationServer.PostHandler {
        @Override
        public void handlePost(final HttpExchange exchange) throws IOException, SQLiteException {
            final String fingerprint;
            try (final JsonReader reader = Json.createReader(exchange.getRequestBody())) {
                final JsonObject object = reader.readObject();
                fingerprint = object.getString("fingerprint");
            } catch (final ClassCastException | JsonException | NullPointerException e) {
                logger.log(Level.WARNING, "invalid request", e);
                exchange.sendResponseHeaders(400, -1);
                return;
            }

            final Account account = verifySession(exchange, false);
            if (account == null) {
                return;
            }

            final byte[] fingerprintBytes;
            try {
                fingerprintBytes = BaseEncoding.base16().decode(fingerprint);
            } catch (final IllegalArgumentException e) {
                exchange.sendResponseHeaders(400, -1);
                return;
            }
            if (!retireDevice(account.userId(), fingerprintBytes)) {
                exchange.sendResponseHeaders(400, -1);
                return;
            }
            exchange.sendResponseHeaders(200, -1);
        }
    }

    // Archives a device of this account with its history. It stops raising alerts and its
    // checks are refused from then on.
    static boolean retireDevice(final long userId, final byte[] fingerprint) throws SQLiteException {
        final SQLiteConnection conn = getLocalAttestationConn();
        try (final SQLiteStatement update = conn.prepare("""
                UPDATE Devices SET retiredTime = ? WHERE userId = ? AND fingerprint = ?
                AND retiredTime IS NULL AND deletionTime IS NULL""")) {
            update.bind(1, System.currentTimeMillis());
            update.bind(2, userId);
            update.bind(3, fingerprint);
            update.step();
        }
        return conn.getChanges() == 1;
    }

    // The same account data as the QR code, as a link only Auditor can receive.
    static String enrollLink(final long userId, final byte[] subscribeKey, final int verifyInterval) {
        final String account = DOMAIN + " " + userId + " " + BaseEncoding.base64().encode(subscribeKey)
                + " " + verifyInterval;
        return "intent://enroll?account=" + java.net.URLEncoder.encode(account, StandardCharsets.UTF_8)
                .replace("+", "%20")
                + "#Intent;scheme=diamaneos-auditor;package=de.diamaneos.auditor;end";
    }

    static class EnrollLinkHandler extends AttestationServer.PostHandler {
        @Override
        public void handlePost(final HttpExchange exchange) throws IOException, SQLiteException {
            final Account account = verifySession(exchange, false);
            if (account == null) {
                return;
            }
            final JsonObjectBuilder result = Json.createObjectBuilder();
            result.add("link", enrollLink(account.userId(), account.subscribeKey(), account.verifyInterval()));
            result.add("userId", account.userId());
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0);
            try (final OutputStream output = exchange.getResponseBody();
                    final JsonWriter writer = Json.createWriter(output)) {
                writer.write(result.build());
            }
        }
    }
}
