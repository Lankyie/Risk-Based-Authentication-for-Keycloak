package de.jlu.rba.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;

class TofuPolicyTest {

    private final ScoringModel model = mock(ScoringModel.class);

    @Test
    void rejectsNullMode() {
        assertThrows(NullPointerException.class, () -> new TofuPolicy(null, 12, model));
    }

    @Test
    void rejectsNullScoringModel() {
        assertThrows(NullPointerException.class, () -> new TofuPolicy(TofuMode.SIMPLE, 12, null));
    }

    @Test
    void rejectsNonPositiveThreshold() {
        for (int threshold : new int[] { 0, -1, Integer.MIN_VALUE }) {
            assertThrows(IllegalArgumentException.class, () -> new TofuPolicy(TofuMode.SIMPLE, threshold, model),
                    "threshold " + threshold);
        }
    }

    @Test
    void rejectsNullHistory() {
        assertThrows(NullPointerException.class, () -> new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(null));
    }

    @Test
    void emptyHistoryIsInsideWindowForEveryMode() {
        for (TofuMode mode : TofuMode.values()) {
            assertEquals(mode, new TofuPolicy(mode, 12, model).modeFor(history(0, 0)), "mode " + mode);
        }
    }

    @Test
    void lastLoginBeforeThresholdIsInsideWindow() {
        assertEquals(TofuMode.SIMPLE, new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(history(11, 11)));
    }

    @Test
    void loginAtThresholdLeavesWindow() {
        assertEquals(TofuMode.OFF, new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(history(12, 12)));
    }

    @Test
    void hugeHistoryLeavesWindow() {
        assertEquals(TofuMode.OFF,
                new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(history(Long.MAX_VALUE, Long.MAX_VALUE)));
    }

    @Test
    void thresholdOneCoversOnlyEmptyHistory() {
        TofuPolicy policy = new TofuPolicy(TofuMode.LOG_ONLY, 1, model);
        assertEquals(TofuMode.LOG_ONLY, policy.modeFor(history(0, 0)));
        assertEquals(TofuMode.OFF, policy.modeFor(history(1, 1)));
    }

    @Test
    void maximumThresholdComparesWithoutOverflow() {
        TofuPolicy policy = new TofuPolicy(TofuMode.SIMPLE, Integer.MAX_VALUE, model);
        assertEquals(TofuMode.SIMPLE, policy.modeFor(history(Integer.MAX_VALUE - 1L, 0)));
        assertEquals(TofuMode.OFF, policy.modeFor(history(Integer.MAX_VALUE, 0)));
        assertEquals(TofuMode.OFF, policy.modeFor(history(Integer.MAX_VALUE + 1L, 0)));
    }

    @Test
    void windowCountsLoadedRowsNotTotalLogins() {
        TofuPolicy policy = new TofuPolicy(TofuMode.SIMPLE, 12, model);
        assertEquals(TofuMode.SIMPLE, policy.modeFor(history(0, 1_000)));
        assertEquals(TofuMode.OFF, policy.modeFor(history(50, 0)));
    }

    @Test
    void negativeLoadedRowsFailLoudly() {
        assertThrows(IllegalStateException.class,
                () -> new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(history(-1, 0)));
    }

    private static UserHistory history(long loadedRows, long totalLogins) {
        UserHistory history = mock(UserHistory.class);
        when(history.loadedRows()).thenReturn(loadedRows);
        when(history.totalLogins()).thenReturn(totalLogins);
        return history;
    }
}