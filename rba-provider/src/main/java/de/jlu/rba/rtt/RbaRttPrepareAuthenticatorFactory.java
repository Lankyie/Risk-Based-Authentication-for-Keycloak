package de.jlu.rba.rtt;

import java.util.Collections;
import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public class RbaRttPrepareAuthenticatorFactory implements AuthenticatorFactory {

    private static final Logger logger = Logger.getLogger(RbaRttPrepareAuthenticatorFactory.class);

    public static final String PROVIDER_ID = "rba-rtt-prepare";
    public static final String RTT_ENABLED = "rtt-enabled";

    private boolean rttEnabled;

    static final Requirement[] requirementChoices = {
            Requirement.REQUIRED,
            Requirement.DISABLED
    };

    @Override
    public Authenticator create(KeycloakSession session) {
        return new RbaRttPrepareAuthenticator(session, rttEnabled);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init(Scope config) {
        rttEnabled = config.getBoolean(RTT_ENABLED, false);

        logger.infof("RBA: script delivery (rba-rtt-prepare) rtt-enabled=%s", rttEnabled);

    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public String getDisplayType() {
        return "RBA RTT Prepare";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return requirementChoices;
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Collections.emptyList();
    }

    @Override
    public String getHelpText() {
        return "Adds the RBA RTT JavaScript to the login form.";
    }

    @Override
    public void close() {
    }
}
