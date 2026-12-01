package de.jlu.rba.authentication;

import java.util.List;

import org.keycloak.Config.Scope;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public final class RbaMfaConditionFactory implements ConditionalAuthenticatorFactory {
    
    private static final String PROVIDER_ID = "rba-mfa-condition";

    private static final Requirement[] REQUIREMENT_CHOICES = { Requirement.REQUIRED, Requirement.DISABLED };

    @Override 
    public ConditionalAuthenticator getSingleton() {
        return RbaMfaCondition.SINGLETON;
    }

    @Override 
    public String getId() {
        return PROVIDER_ID;
    }

    @Override 
    public String getDisplayType() {
        return "Condition - RBA requires MFA";
    }

    @Override 
    public String getHelpText() {
        return "Matches when the RBA authenticator decides that a second factory is required.";
    }

    @Override 
    public boolean isConfigurable() {
        return false;
    }

    @Override 
    public Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES.clone();
    }

    @Override 
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override 
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }

    @Override 
    public String getReferenceCategory() {
        return null;
    }

    @Override 
    public void init(Scope config) {
    }

    @Override 
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override 
    public void close() {
    }
}