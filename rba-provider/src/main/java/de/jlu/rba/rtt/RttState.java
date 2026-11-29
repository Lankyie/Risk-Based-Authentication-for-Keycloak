package de.jlu.rba.rtt;

import java.util.Map;

import de.jlu.rba.model.feature.IpAddressNormalizer;

public record RttState(long tSend, long min, String ip, int rounds) {

    public static RttState fromMap(Map<String, String> state) {
        if (state == null) {
            return null;
        }

        try {
            long tSend = Long.parseLong(state.get(RttConstants.STATE_T_SEND));
            long min = Long.parseLong(state.get(RttConstants.STATE_MIN));
            String ip = state.get(RttConstants.STATE_IP);
            int rounds = Integer.parseInt(state.get(RttConstants.STATE_ROUNDS));

            if (tSend <= 0 || (min != RttConstants.NO_SAMPLE && min <= 0) || rounds < 0 || !IpAddressNormalizer.isResolved(ip)) {
                return null;
            }

            return new RttState(tSend, min, ip, rounds);
        } catch (RuntimeException e) {
            return null;
        }
    }

    public Map<String, String> toMap() {
        return Map.of(
                RttConstants.STATE_T_SEND, Long.toString(tSend),
                RttConstants.STATE_MIN, Long.toString(min),
                RttConstants.STATE_IP, ip,
                RttConstants.STATE_ROUNDS, Integer.toString(rounds));
    }

    public RttState advance(long tArrival, long nextTSend) {
        if (nextTSend <= 0) {
            throw new IllegalArgumentException("RBA: next RTT send timestamp must be positive");
        }

        long delta = tArrival - tSend;
        long nextMin = min;

        if (rounds > 0 && delta > 0) {
            nextMin = min == RttConstants.NO_SAMPLE ? delta : Math.min(min, delta);
        }

        return new RttState(nextTSend, nextMin, ip, rounds + 1);
    }

    public boolean isChainEnd() {
        return rounds >= RttConstants.RTT_MAX_ROUNDS;
    }
}
