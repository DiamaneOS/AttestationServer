package app.attestation.server;

import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/** Focused regressions for the downstream trust boundaries, without hardware claims. */
public final class DiamaneOSPolicyTest {
    public static void main(final String[] args) throws Exception {
        final String stockFp6 = "C8677EB0A60727BCCB4AB2BB9B7B156A94A7B729E4720FA21194122E39248177";
        final var fp6 = AttestationProtocol.fingerprintsStock.get(stockFp6);
        require(fp6 != null && !fp6.requiresStrongBox(), "authenticated FP6 entry must use the TEE rule");
        require(AttestationProtocol.fingerprintsStock.entrySet().stream()
                .filter(entry -> !entry.getKey().equals(stockFp6))
                .allMatch(entry -> entry.getValue().requiresStrongBox()),
                "other allowlisted devices must retain StrongBox enforcement");
        require(AttestationProtocol.fingerprintsNonStock.values().stream()
                .allMatch(AttestationProtocol.DeviceInfo::requiresStrongBox),
                "existing custom-OS entries must retain StrongBox enforcement");
        require(new AttestationProtocol.DeviceInfo("Fairphone 6", 300, 300, false, "Stock")
                .requiresStrongBox(), "a display name alone must not grant a TEE exception");
        require(AttestationProtocol.fingerprintsStock.get("0".repeat(64)) == null &&
                AttestationProtocol.fingerprintsNonStock.get("0".repeat(64)) == null,
                "unknown verified-boot keys must not receive an FP6 exception");
        final TrustConfig trust = TrustConfig.get();
        require(trust.devices.stream().map(TrustConfig.Device::info).allMatch(info -> !info.requiresStrongBox()
                && info.attestationVersion() == 300 && info.keymasterVersion() == 300),
                "DiamaneOS devices must use the TEE rule with their minimum versions");
        require(trust.devices.stream().noneMatch(device ->
                AttestationProtocol.fingerprintsStock.containsKey(device.verifiedBootKey()) ||
                AttestationProtocol.fingerprintsNonStock.containsKey(device.verifiedBootKey())),
                "a DiamaneOS key must only be in the trust configuration");
        require(!trust.auditorReleaseSigner.isEmpty(), "the DiamaneOS Auditor signer must be configured");
        operationalLog();
        System.out.println("DiamaneOS trust-policy regressions passed; no device attestation is claimed.");
    }

    // Failures that stop alerts reach the journal, rate limited and without identifiers.
    private static void operationalLog() {
        final List<LogRecord> records = new ArrayList<>();
        final Logger logger = Logger.getLogger("app.attestation");
        logger.setUseParentHandlers(false);
        logger.addHandler(new Handler() {
            @Override
            public void publish(final LogRecord record) {
                records.add(record);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        });
        final Exception failure = new Exception("mail to someone@example.org",
                new java.net.SocketTimeoutException("host mail.example.org"));
        OperationalLog.report("test failure", failure, 1000);
        OperationalLog.report("test failure", failure, 1000 + OperationalLog.INTERVAL_MS - 1);
        require(records.size() == 1, "a repeated failure must wait for the interval");
        require(records.get(0).getLevel() == SyslogLevel.CRIT, "the line must pass the CRIT filter");
        require(records.get(0).getThrown() == null, "a stack trace can hold an address");
        require(!records.get(0).getMessage().contains("example.org"), "the line must hold no identifiers");
        require(records.get(0).getMessage().contains("java.net.SocketTimeoutException"), "the line must name the cause");
        OperationalLog.report("test failure", failure, 1000 + OperationalLog.INTERVAL_MS);
        require(records.size() == 2, "a failure that lasts must show again");
        OperationalLog.report("other failure", null, 1000);
        require(records.size() == 3, "another failure must show at once");
    }

    private static void require(final boolean condition, final String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
