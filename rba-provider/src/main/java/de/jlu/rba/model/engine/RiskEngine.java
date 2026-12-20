package de.jlu.rba.model.engine;

import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.UserHistory;

/**
 * Evaluates login risk for a single authentication attempt.
 * 
 * <p>Contract:</p>
 * <ul>
 * <li>Must return a {@link RiskScore} within {@code [0.0, 1.0]}.</li>
 * <li>Must query {@link GlobalStats} only within the requested {@code ReadSet}.</li> 
 * <li>Must not mutate {@link LoginContext}, {@link UserHistory},
 * {@link GlobalStats}, or persistence state.</li>
 * <li>May throw {@link IllegalStateException} on inconsistent statistics or
 * scoring-contract violations. Unexpected programming errors should not be
 * swallowed silently.</li>
 * </ul>
 */
public interface RiskEngine {
    RiskScore score(LoginContext loginContext, UserHistory userHistory, GlobalStats globalStats);

    String modelId();
}
