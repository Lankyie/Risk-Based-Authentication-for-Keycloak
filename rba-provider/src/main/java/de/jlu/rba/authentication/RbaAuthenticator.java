package de.jlu.rba.authentication;

import java.time.Instant;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import de.jlu.rba.model.ScoringGate;
import de.jlu.rba.model.UserAgentFeatures;
import de.jlu.rba.userAgent.UserAgentAnalyzer;
import de.jlu.rba.userAgent.UserAgentAnalyzerComponent;

public class RbaAuthenticator implements Authenticator {

   private static final Logger logger = Logger.getLogger(RbaAuthenticator.class);
   private final RbaFeatureExtractor featureExtractor;
   private final UserAgentAnalyzerComponent userAgentComponent;

   public RbaAuthenticator(RbaFeatureExtractor featureExtractor, UserAgentAnalyzerComponent userAgentComponent) {
      this.featureExtractor = featureExtractor;
      this.userAgentComponent = userAgentComponent;
   }

   @Override
   public void authenticate(AuthenticationFlowContext context) {
      KeycloakSession session = context.getSession();
      RealmModel realm = context.getRealm();
      UserModel user = context.getUser();

      String rawIp = context.getConnection().getRemoteAddr();
      String normalizedIp = featureExtractor.normalizeIpAddress(rawIp);

      String rawUserAgent = featureExtractor.extractUserAgent(session);
      ScoringGate gate = new ScoringGate();

      if (!userAgentComponent.isAvailable()) {
         gate.record(userAgentComponent.source(), "UserAgentAnalyzer unavailable since startup.");
      }

      if (!gate.canScore()) {
         logger.warnf("Risk calculation bypassed due to systemic component failures: %s. Failing closed by denying login.", gate.getFailures());
         context.failure(AuthenticationFlowError.INTERNAL_ERROR);
         return;
      }

      UserAgentAnalyzer analyzer = userAgentComponent.getAnalyzer().orElseThrow(() -> new IllegalStateException("ScoringGate denied scoring, but getAnalyzer was reached due to invalid gate logic."));
      UserAgentFeatures userAgentFeatures = analyzer.analyze(rawUserAgent);

      String realmName = realm.getName();
      String userName = user.getUsername();
      Instant authTime = Instant.now();

      logger.debugf("RBA-Audit -> Realm '%s' | User: '%s' | Browser: '%s' | device: '%s' | OS: '%s' | Authtime: '%s'", realmName, userName, userAgentFeatures.browser(), userAgentFeatures.deviceType(), userAgentFeatures.os(), authTime);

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