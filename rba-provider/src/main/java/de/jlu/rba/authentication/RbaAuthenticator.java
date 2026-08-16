package de.jlu.rba.authentication;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import org.jboss.logging.Logger;


public class RbaAuthenticator implements Authenticator {
    
    private static final Logger logger = Logger.getLogger(RbaAuthenticator.class);

    @Override
    public void authenticate (AuthenticationFlowContext context) {
        logger.info("Methode authenticate wird aufgerufen");
        logger.info(context.getConnection().getRemoteAddr());
        context.success();
    }

    @Override
    public void action (AuthenticationFlowContext context) {
    }

    @Override
    public boolean requiresUser () {
       return true;
    }

    @Override
    public boolean configuredFor (KeycloakSession session, RealmModel realm, UserModel user) {
       return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel model, UserModel user) {
   }

    @Override
    public void close () {
       // Aufräumen oder leer lassen
    }
}