package de.jlu.rba.model.engine;

import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.UserHistory;

public interface RiskEngine {
    RiskScore score(LoginContext loginContext, UserHistory userHistory, GlobalStats globalStats);

    String modelId();
}
