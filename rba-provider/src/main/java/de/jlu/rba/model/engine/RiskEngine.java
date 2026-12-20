package de.jlu.rba.model.engine;

import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.UserHistory;

/**
 * Evaluates login risk for a single authentication attempt.
 *
 * <p>
 * Contract:
 * </p>
 * <ul>
 * <li>Must return a non-null {@link RiskScore} within {@code [0.0, 1.0]}.</li>
 * <li>Must query {@link GlobalStats} only within the requested
 * {@code ReadSet}.</li>
 * <li>Must not mutate {@link LoginContext}, {@link UserHistory},
 * {@link GlobalStats}, or persistence state.</li>
 * <li>Must be thread-safe and hold no mutable state after construction, because
 * a single instance is constructed at startup and shared across concurrent
 * logins.</li>
 * <li>Arguments passed to {@link #score} are never null. Implementations may
 * still guard them with {@code Objects.requireNonNull}.</li>
 * <li>May throw {@link IllegalStateException} on inconsistent statistics or
 * scoring-contract violations. Only {@link IllegalStateException} is handled by
 * the caller. Other runtime exceptions (such as {@link NullPointerException} or
 * {@link IllegalArgumentException}) propagate as programming errors.</li>
 * </ul>
 */
public interface RiskEngine {
    RiskScore score(LoginContext loginContext, UserHistory userHistory, GlobalStats globalStats);

    /**
     * Returns the identifier of this engine instance for startup logging and
     * {@code rba-model} event details.
     *
     * <p>
     * Contract: must be non-null and non-blank, must not throw, must be cheap (no
     * I/O or scoring work), and must remain constant for the lifetime of the
     * instance because it is read on every scored login before {@link #score} (so
     * it also appears on {@code SCORING_FAILED} events). For learned models, this
     * should identify the exact artifact such as {@code FNN name@hash}.
     * </p>
     *
     * @return stable non-blank engine or model identifier
     */
    String modelId();
}
