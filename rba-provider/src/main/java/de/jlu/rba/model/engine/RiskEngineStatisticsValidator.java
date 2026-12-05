package de.jlu.rba.model.engine;

import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.UserHistory;

public final class RiskEngineStatisticsValidator {
    
    private RiskEngineStatisticsValidator() {
    }

    static void validate(UserHistory userHistory, GlobalStats globalStats, String engineName) {
        long userRows = userHistory.loadedRows();
        long numGlobal = globalStats.numGlobal();
        long numUsers = globalStats.numUsers();

        if (numGlobal < 0 || numUsers < 0) {
            throw new IllegalStateException("Global stats must not be negative: numGlobal=" + numGlobal + ", numUsers=" + numUsers);
        }

        if (numGlobal == 0 || numUsers == 0) {
            throw new IllegalStateException("Global stats must not be empty, scoring with " + engineName + " not possible: numGlobal=" + numGlobal + ", numUsers=" + numUsers);
        }

        if (userRows > numGlobal) {
            throw new IllegalStateException("User history (" + userRows + ") exceeds global history (" + numGlobal + "): statistics window is inconsistent.");
        }

        if (userRows < 0) {
            throw new IllegalStateException("User history must not be negative.");
        }
    }
}
