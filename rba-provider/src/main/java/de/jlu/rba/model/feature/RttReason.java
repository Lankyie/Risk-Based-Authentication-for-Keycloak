package de.jlu.rba.model.feature;

public enum RttReason {

    MEASURED,
    MISSING_FIELD,
    INVALID_NONCE,
    UNKNOWN_NONCE,
    INCOMPLETE_ROUNDS,
    STORE_UNAVAILABLE,
    IP_MISMATCH,
    IMPLAUSIBLE;

    public boolean isMeasured() {
        return this == MEASURED;
    }
}