package app.attestation.server;

import app.attestation.server.sqlite.SQLiteConnection;
import app.attestation.server.sqlite.SQLiteException;
import app.attestation.server.sqlite.SQLiteStatement;
import com.google.common.collect.ImmutableMap;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonReader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.function.ToIntFunction;
import java.util.regex.Pattern;

// Names the release a DiamaneOS phone started from its verified boot hash, which the bootloader sets,
// and compares the release's versions with the reported ones, for the account page and the alerts. No check
// depends on the list, which can lag behind a release.
final class KnownReleases {
    private static final Pattern RELEASE = Pattern.compile("[0-9]{10}");
    private static final Pattern HASH = Pattern.compile("[0-9A-F]{64}");
    // Without the boot patch level, which a factory image doesn't give with certainty
    static final List<String> VALUES = List.of("osVersion", "osPatchLevel", "vendorPatchLevel");

    // By verified boot hash. Empty if the list can't be read, so the page and the alerts go on without it.
    static final ImmutableMap<String, JsonObject> RELEASES = load("diamaneos-releases.json");

    private KnownReleases() {}

    static ImmutableMap<String, JsonObject> load(final String resource) {
        try (final InputStream stream = KnownReleases.class.getResourceAsStream(resource)) {
            return parse(stream.readAllBytes());
        } catch (final IOException | RuntimeException e) {
            OperationalLog.report("release list not loaded", e);
            return ImmutableMap.of();
        }
    }

    static ImmutableMap<String, JsonObject> parse(final byte[] json) {
        final ImmutableMap.Builder<String, JsonObject> releases = ImmutableMap.builder();
        try (final JsonReader reader = Json.createReader(new ByteArrayInputStream(json))) {
            for (final JsonObject release : reader.readArray().getValuesAs(JsonObject.class)) {
                final String hash = release.getString("verifiedBootHash");
                if (!RELEASE.matcher(release.getString("release")).matches() || !HASH.matcher(hash).matches()) {
                    throw new IllegalArgumentException("invalid release: " + release);
                }
                VALUES.forEach(release::getInt);
                releases.put(hash, release);
            }
        }
        return releases.buildOrThrow();
    }

    static JsonArray addToDevices(final JsonArray devices) {
        final JsonArrayBuilder result = Json.createArrayBuilder();
        for (final JsonObject device : devices.getValuesAs(JsonObject.class)) {
            final JsonObjectBuilder builder = Json.createObjectBuilder();
            device.forEach(builder::add);
            if (isDiamaneOS(device.getString("verifiedBootKey"), device.getInt("pinnedSecurityLevel"))) {
                builder.add("startedRelease", startedRelease(RELEASES, device.getString("verifiedBootHash", ""),
                        value -> device.getInt("pinned" + Character.toUpperCase(value.charAt(0)) + value.substring(1), 0)));
            }
            result.add(builder);
        }
        return result.build();
    }

    static JsonArray addToHistory(final SQLiteConnection conn, final byte[] fingerprint, final JsonArray attestations)
            throws SQLiteException {
        try (final SQLiteStatement select = conn.prepare(
                "SELECT hex(pinnedVerifiedBootKey), pinnedSecurityLevel FROM Devices WHERE fingerprint = ?")) {
            select.bind(1, fingerprint);
            if (!select.step() || !isDiamaneOS(select.columnString(0), select.columnInt(1))) {
                return attestations;
            }
        }
        final JsonArrayBuilder result = Json.createArrayBuilder();
        for (final JsonObject attestation : attestations.getValuesAs(JsonObject.class)) {
            final JsonObjectBuilder builder = Json.createObjectBuilder();
            attestation.forEach(builder::add);
            result.add(builder.add("startedRelease", startedRelease(RELEASES,
                    attestation.getString("verifiedBootHash", ""),
                    value -> attestation.getInt(value, 0))));
        }
        return result.build();
    }

    static boolean isDiamaneOS(final String verifiedBootKey, final int securityLevel) {
        try {
            return TrustConfig.get().device(verifiedBootKey, securityLevel) != null;
        } catch (final GeneralSecurityException | IOException e) {
            throw new IllegalStateException(e);
        }
    }

    // What the hash says, and for a mismatch the release's own values that the report contradicts.
    static JsonObjectBuilder startedRelease(final ImmutableMap<String, JsonObject> releases, final String hash,
            final ToIntFunction<String> reported) {
        final JsonObjectBuilder result = Json.createObjectBuilder();
        if (hash.matches("0*")) {
            return result.add("status", "missing");
        }
        final JsonObject release = releases.get(hash);
        if (release == null) {
            return result.add("status", "unknown");
        }
        final JsonObjectBuilder expected = Json.createObjectBuilder();
        boolean matches = true;
        for (final String value : VALUES) {
            if (reported.applyAsInt(value) != release.getInt(value)) {
                expected.add(value, release.getInt(value));
                matches = false;
            }
        }
        result.add("release", release.getString("release"));
        return matches ? result.add("status", "match") : result.add("status", "mismatch").add("expected", expected);
    }
}
