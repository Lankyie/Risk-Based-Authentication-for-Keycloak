package de.jlu.rba.model.decision;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import de.jlu.rba.model.engine.ScoringModel;
import de.jlu.rba.model.stats.UserHistory;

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
    void thresholdOneCoversOnlyEmptyHistory() {
        TofuPolicy policy = new TofuPolicy(TofuMode.LOG_AND_ALLOW, 1, model);

        assertEquals(
                Optional.of(TofuMode.REQUIRE_MFA),
                policy.modeFor(history(0, 0)));

        assertEquals(
                Optional.empty(),
                policy.modeFor(history(1, 1)));
    }

    @ParameterizedTest
    @EnumSource(TofuMode.class)
    void firstHistoryRowUsesConfiguredTofuMode(TofuMode mode) {
        TofuPolicy policy = new TofuPolicy(mode, 12, model);

        assertEquals(Optional.of(mode), policy.modeFor(history(1, 1)));
    }

    @Test
    void windowCountsLoadedRowsNotTotalLogins() {
        TofuPolicy policy = new TofuPolicy(TofuMode.SIMPLE, 12, model);
        assertEquals(Optional.of(TofuMode.SIMPLE), policy.modeFor(history(5, 1_000)));
        assertEquals(Optional.empty(), policy.modeFor(history(50, 0)));
    }

    @ParameterizedTest
    @EnumSource(TofuMode.class)
    void emptyHistoryAlwaysRequiresMfaForEveryValidThreshold(TofuMode mode) {
        for (int threshold : new int[] { 1, 2, 12 }) {
            TofuPolicy policy = new TofuPolicy(mode, threshold, model);

            assertEquals(
                    Optional.of(TofuMode.REQUIRE_MFA),
                    policy.modeFor(history(0, 0)),
                    "mode=" + mode + ", threshold=" + threshold);
        }
    }

    @Test
    void everyModeLeavesWindowAtThreshold() {
        for (TofuMode mode : TofuMode.values()) {
            assertEquals(Optional.empty(), new TofuPolicy(mode, 12, model).modeFor(history(12, 12)), "mode " + mode);
        }
    }

    @Test
    void lastLoginBeforeThresholdIsInsideWindow() {
        assertEquals(Optional.of(TofuMode.SIMPLE),
                new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(history(11, 11)));
    }

    @Test
    void loginAtThresholdLeavesWindow() {
        assertEquals(Optional.empty(), new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(history(12, 12)));
    }

    @Test
    void hugeHistoryLeavesWindow() {
        assertEquals(Optional.empty(),
                new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(history(Long.MAX_VALUE, Long.MAX_VALUE)));
    }

    @Test
    void requireMfaIsReturnedInsideWindow() {
        TofuPolicy policy = new TofuPolicy(TofuMode.REQUIRE_MFA, 12, model);
        assertEquals(Optional.of(TofuMode.REQUIRE_MFA), policy.modeFor(history(5, 5)));
        assertEquals(Optional.empty(), policy.modeFor(history(12, 12)));
    }

    @Test
    void maximumThresholdComparesWithoutOverflow() {
        TofuPolicy policy = new TofuPolicy(TofuMode.SIMPLE, Integer.MAX_VALUE, model);
        assertEquals(Optional.of(TofuMode.SIMPLE), policy.modeFor(history(Integer.MAX_VALUE - 1L, 0)));
        assertEquals(Optional.empty(), policy.modeFor(history(Integer.MAX_VALUE, 0)));
        assertEquals(Optional.empty(), policy.modeFor(history(Integer.MAX_VALUE + 1L, 0)));
    }

    @Test
    void negativeLoadedRowsFailLoudly() {
        for (long rows : new long[] { -1, Long.MIN_VALUE }) {
            assertThrows(IllegalStateException.class,
                    () -> new TofuPolicy(TofuMode.SIMPLE, 12, model).modeFor(history(rows, 0)), "rows " + rows);
        }
    }

    @Test
    void scoringModelIsExposedUnchanged() {
        assertEquals(model, new TofuPolicy(TofuMode.SIMPLE, 12, model).scoringModel());
    }

    private static UserHistory history(long loadedRows, long totalLogins) {
        UserHistory history = mock(UserHistory.class);
        when(history.loadedRows()).thenReturn(loadedRows);
        when(history.totalLogins()).thenReturn(totalLogins);
        return history;
    }
}