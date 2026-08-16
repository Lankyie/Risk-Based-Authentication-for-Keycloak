package de.jlu.rba.authentication;
import java.util.Collections;
import java.util.List;

import org.keycloak.Config.Scope;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public class RbaAuthenticatorFactory implements AuthenticatorFactory {

    static final RbaAuthenticator SINGLETON = new RbaAuthenticator();
    public static final String PROVIDER_ID = "rba-authenticator";
    static final Requirement[] requirementChoices = {Requirement.REQUIRED, Requirement.DISABLED};

    @Override
    public void close() {
        // TODO Auto-generated method stub
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init(Scope config) {
        // TODO Auto-generated method stub
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // TODO Auto-generated method stub
        
    }

    @Override
    public String getDisplayType() {
        return "Risk-based Authentication";
    }

    @Override
    public String getReferenceCategory() {
        // TODO Auto-generated method stub
        return null;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return requirementChoices;
    }

    @Override
    public boolean isConfigurable() {
        // TODO Auto-generated method stub
        return false;
    }

    @Override
    public boolean isUserSetupAllowed() {
        // TODO Auto-generated method stub
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Collections.emptyList();
    }

    @Override
    public String getHelpText() {
        return "Calculates a risk score based on user and network parameters and dynamically requires MFA or blocks the login attempt depending on the risk score and thresholds";
    }
}