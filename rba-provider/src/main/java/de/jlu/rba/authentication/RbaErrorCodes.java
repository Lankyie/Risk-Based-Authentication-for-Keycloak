package de.jlu.rba.authentication;

import java.util.Set;

public final class RbaErrorCodes {

    public static final String RBA_REJECTED = "rba_rejected";
    public static final String RBA_SOURCE_UNAVAILABLE = "rba_source_unavailable";
    public static final String RBA_CONFIG_INVALID = "rba_config_invalid";

    private static final Set<String> RBA_CODES = Set.of(RBA_REJECTED, RBA_SOURCE_UNAVAILABLE, RBA_CONFIG_INVALID);

    private RbaErrorCodes() {
    }

    public static boolean isRbaError(String error) {
        return error != null && RBA_CODES.contains(error);
    }
}
