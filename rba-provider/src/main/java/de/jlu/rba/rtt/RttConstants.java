package de.jlu.rba.rtt;

public final class RttConstants {

    public static final String PROVIDER_ID = "rba-rtt";

    public static final String STATE_KEY_PREFIX = "rba-rtt:";
    public static final String STATE_T_SEND = "t_send";
    public static final String STATE_MIN = "min";
    public static final String STATE_IP = "ip";
    public static final String STATE_ROUNDS = "rounds";

    public static final long NO_SAMPLE = -1L;

    public static final long NONCE_TTL_SECONDS = 120;
    public static final int RTT_MIN_ROUNDS = 3;
    public static final int RTT_MAX_ROUNDS = 5;
    public static final int RTT_MAX_PLAUSIBLE_MS = 2000;

    private RttConstants() {
    }
}
