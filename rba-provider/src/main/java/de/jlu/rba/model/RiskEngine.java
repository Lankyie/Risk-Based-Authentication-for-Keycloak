package de.jlu.rba.model;

public interface RiskEngine {
    RiskScore score(LoginContext loginContext, UserHistory userHistory, GlobalStats globalStats);

    String modelId();
}
