package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.UserHistory;

class RiskEngineStatisticsValidatorTest {

    @Test
    void rejectsNegativeUserHistoryRows() {
        UserHistory userHistory = mock(UserHistory.class);
        GlobalStats globalStats = mock(GlobalStats.class);

        when(userHistory.loadedRows()).thenReturn(-1L);
        when(globalStats.numGlobal()).thenReturn(10L);
        when(globalStats.numUsers()).thenReturn(2L);

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> RiskEngineStatisticsValidator.validate(userHistory, globalStats, "ExtendRiskEngine"));

        assertEquals("User history must not be negative.", exception.getMessage());
    }
}