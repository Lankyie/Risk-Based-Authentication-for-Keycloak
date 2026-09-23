package de.jlu.rba.rtt;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.Urls;
import org.keycloak.theme.Theme;

public class RbaRttPrepareAuthenticator implements Authenticator {

    private static final Logger logger = Logger.getLogger(RbaRttPrepareAuthenticator.class);

    private final KeycloakSession session;
    private final boolean rttEnabled;

    public RbaRttPrepareAuthenticator(KeycloakSession session, boolean rttEnabled) {
        this.session = session;
        this.rttEnabled = rttEnabled;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        if (!rttEnabled) {
            context.success();
            return;
        }

        try {
            String loginTheme = session.theme().getTheme(Theme.Type.LOGIN).getName();
            String scriptUrl = Urls.themeRoot(session.getContext().getUri().getBaseUri()) + "/login/" + loginTheme
                    + "/js/rba-rtt.js";

            context.form().addScript(scriptUrl);
        } catch (Exception e) {
            logger.warn("RBA: failed to prepare RTT script.", e);
        }

        context.success();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void close() {
    }
}
