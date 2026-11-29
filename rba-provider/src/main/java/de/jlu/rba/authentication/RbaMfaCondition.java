package de.jlu.rba.authentication;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import de.jlu.rba.model.decision.RiskDecision;

public class RbaMfaCondition implements ConditionalAuthenticator {
    
    static final RbaMfaCondition SINGLETON = new RbaMfaCondition();

    @Override 
    public boolean matchCondition(AuthenticationFlowContext context) {
        String decision = context.getAuthenticationSession().getAuthNote(RbaAuthenticator.DECISION_NOTE);
        return RiskDecision.MFA.name().equals(decision);
    }

    @Override 
    public void action (AuthenticationFlowContext context) {
    }

    @Override 
    public boolean requiresUser() {
        return true;
    }

    @Override 
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override 
    public void close () {
    }
}
