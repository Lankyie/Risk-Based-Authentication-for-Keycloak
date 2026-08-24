package de.jlu.rba.authentication;

import java.time.Instant;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import de.jlu.rba.model.FeatureValues;

public class RbaAuthenticator implements Authenticator {

   private static final Logger logger = Logger.getLogger(RbaAuthenticator.class);
   private final RbaFeatureExtractor featureExtractor;

   public RbaAuthenticator(RbaFeatureExtractor featureExtractor) {
      this.featureExtractor = featureExtractor;
   }

   @Override
   public void authenticate(AuthenticationFlowContext context) {
      logger.debugf("Methode authenticate wird aufgerufen");

      KeycloakSession session = context.getSession();
      RealmModel realm = context.getRealm();
      UserModel user = context.getUser();

      String rawIp = context.getConnection().getRemoteAddr();
      String normalizedIp = featureExtractor.normalizeIpAddress(rawIp);

      String userAgent = featureExtractor.extractUserAgent(session);

      String realmName = (realm != null) ? realm.getName() : FeatureValues.UNRESOLVED;
      String userName = (user != null) ? user.getUsername() : FeatureValues.UNRESOLVED;
      Instant authTime = Instant.now();

      logger.debugf("RBA-Audit -> Realm '%s' | User: '%s' | UserAgent  '%s' | Authtime: '%s'", realmName, userName, userAgent, authTime);

      context.success();
   }

   @Override
   public void action(AuthenticationFlowContext context) {
   }

   @Override
   public boolean requiresUser() {
      return true;
   }

   @Override
   public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
      return true;
   }

   @Override
   public void setRequiredActions(KeycloakSession session, RealmModel model, UserModel user) {
   }

   @Override
   public void close() {
   }
}