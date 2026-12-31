package app.attestation.server;

import app.attestation.server.attestation.ParsedAttestationRecord;
import com.google.common.collect.ImmutableList;
import jakarta.json.JsonArray;
import jakarta.json.JsonException;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.regex.Pattern;

// Devices running DiamaneOS and the keys trusted for them, kept as data so device specifics stay
// out of the verification code.
final class TrustConfig {
    static final String FORMAT = "diamaneos-attestation-trust";
    // Test deployments can point this at another file. Production uses the bundled resource.
    static final String PATH_PROPERTY = "diamaneos.trust";
    private static final Pattern SHA256_HEX = Pattern.compile("[0-9A-F]{64}");

    record Device(String name, String osName, String verifiedBootKey, int securityLevel,
            int attestationVersion, int keyMintVersion) {

        AttestationProtocol.DeviceInfo info() {
            return new AttestationProtocol.DeviceInfo(name, attestationVersion, keyMintVersion, false, osName, false);
        }
    }

    final String auditorReleaseSigner;
    final ImmutableList<Device> devices;

    private TrustConfig(final String auditorReleaseSigner, final ImmutableList<Device> devices) {
        this.auditorReleaseSigner = auditorReleaseSigner;
        this.devices = devices;
    }

    private static TrustConfig instance;

    static synchronized TrustConfig get() throws GeneralSecurityException, IOException {
        if (instance == null) {
            final String path = System.getProperty(PATH_PROPERTY);
            if (path != null) {
                instance = parse(Files.readAllBytes(Path.of(path)));
            } else {
                try (final InputStream stream = TrustConfig.class.getResourceAsStream("diamaneos-trust.json")) {
                    instance = parse(stream.readAllBytes());
                }
            }
        }
        return instance;
    }

    static TrustConfig parse(final byte[] json) throws GeneralSecurityException {
        try (final JsonReader reader = Json.createReader(new ByteArrayInputStream(json))) {
            final JsonObject root = reader.readObject();
            if (!FORMAT.equals(root.getString("format")) || root.getJsonNumber("version").intValueExact() != 1) {
                throw new GeneralSecurityException("unsupported trust configuration");
            }
            final String signer = root.getString("auditorReleaseSigner");
            if (!signer.isEmpty() && !SHA256_HEX.matcher(signer).matches()) {
                throw new GeneralSecurityException("invalid Auditor signer digest");
            }
            final ImmutableList.Builder<Device> devices = ImmutableList.builder();
            final JsonArray deviceArray = root.getJsonArray("devices");
            for (final JsonObject device : deviceArray.getValuesAs(JsonObject.class)) {
                final String verifiedBootKey = device.getString("verifiedBootKey");
                if (!SHA256_HEX.matcher(verifiedBootKey).matches()) {
                    throw new GeneralSecurityException("invalid verified boot key");
                }
                devices.add(new Device(device.getString("name"), device.getString("osName"), verifiedBootKey,
                        securityLevel(device.getString("securityLevel")),
                        device.getJsonNumber("attestationVersion").intValueExact(),
                        device.getJsonNumber("keyMintVersion").intValueExact()));
            }
            return new TrustConfig(signer, devices.build());
        } catch (final JsonException | ClassCastException | NullPointerException | ArithmeticException |
                IllegalArgumentException e) {
            throw new GeneralSecurityException("invalid trust configuration", e);
        }
    }

    // The device whose own OS key this is, or null.
    Device device(final String verifiedBootKey, final int securityLevel) {
        return devices.stream()
                .filter(d -> d.verifiedBootKey.equals(verifiedBootKey) && d.securityLevel == securityLevel)
                .findFirst().orElse(null);
    }

    private static int securityLevel(final String name) throws GeneralSecurityException {
        return switch (name) {
            case "TRUSTED_ENVIRONMENT" -> ParsedAttestationRecord.securityLevelToInt(
                    ParsedAttestationRecord.SecurityLevel.TRUSTED_ENVIRONMENT);
            case "STRONG_BOX" -> ParsedAttestationRecord.securityLevelToInt(
                    ParsedAttestationRecord.SecurityLevel.STRONG_BOX);
            default -> throw new GeneralSecurityException("invalid security level: " + name);
        };
    }
}
