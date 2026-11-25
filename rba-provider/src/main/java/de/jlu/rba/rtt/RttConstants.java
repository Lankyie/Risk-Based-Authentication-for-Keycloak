package de.jlu.rba.rtt;

public final class RttConstants {

    public static final String PROVIDER_ID = "rba-rtt";

    public static final String STATE_KEY_PREFIX = "rba-rtt:";
    public static final String STATE_T_SEND = "t_send";
    public static final String STATE_MIN = "min";
    public static final String STATE_IP = "ip";
    public static final String STATE_ROUNDS = "rounds";
    public static final String FINAL_HEADER = "rba-rtt-final";
    //Used as the hidden form field name in rba-rtt.js to submit the final nonce to the authenticator
    public static final String NONCE_FIELD_NAME = "rba-rtt-nonce";

    public static final long NO_SAMPLE = -1L;

    public static final long NONCE_TTL_SECONDS = 120;
    public static final int RTT_MIN_ROUNDS = 3;
    public static final int RTT_MAX_ROUNDS = 5;
    public static final int RTT_MAX_PLAUSIBLE_MS = 2000;

    public static final int RATE_LIMIT_MAX_ENTRIES = 10_000;
    public static final double RATE_LIMIT_CAPACITY = 24.0;
    public static final double RATE_LIMIT_TOKENS_PER_MINUTE = 96.0;
    public static final double NANOS_PER_MINUTE = 60_000_000_000.0;

    private RttConstants() {
    }
}
