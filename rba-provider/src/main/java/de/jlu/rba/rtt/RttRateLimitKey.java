package de.jlu.rba.rtt;

import java.net.InetAddress;
import java.util.HexFormat;
import java.util.Objects;

public final class RttRateLimitKey {

    private RttRateLimitKey() {
    }

    public static String fromIp(InetAddress address) {
        Objects.requireNonNull(address, "address must not be null");

        byte[] bytes = address.getAddress();

        if (bytes.length == 4) {
            return "v4:" + HexFormat.of().formatHex(bytes);
        }
        if (bytes.length == 16) {
            return "v6:" + HexFormat.of().formatHex(bytes, 0, 8);
        }

        throw new IllegalArgumentException("RBA: unsupported IP address length: " + bytes.length);
    }
}
