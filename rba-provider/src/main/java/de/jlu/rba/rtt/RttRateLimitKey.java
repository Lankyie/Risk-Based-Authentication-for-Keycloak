package de.jlu.rba.rtt;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HexFormat;

import de.jlu.rba.model.feature.IpAddressNormalizer;

public final class RttRateLimitKey {

    private RttRateLimitKey() {
    }

    public static String fromIp(String normalizedIp) {
        // Expects a normalized IP literal. If not satisfied, {@link InetAddress#getByName(String)} may trigger a DNS lookup.
        if(!IpAddressNormalizer.isResolved(normalizedIp)) {
            throw new IllegalArgumentException("RBA: cannot create rate-limit key for unresolved IP");
        }

        try {
            byte[] address = InetAddress.getByName(normalizedIp).getAddress();

            if (address.length == 4) {
                return "v4:" + HexFormat.of().formatHex(address);
            }
            if (address.length == 16) {
                return "v6:" + HexFormat.of().formatHex(address, 0, 8);
            }

            throw new IllegalArgumentException("RBA: unsupported IP adress length: " + address.length);

        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("RBA: normalized IP address is invalid.", e);
        }
    }
}
