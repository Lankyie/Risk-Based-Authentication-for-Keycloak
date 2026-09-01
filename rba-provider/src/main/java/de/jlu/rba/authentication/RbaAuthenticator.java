package de.jlu.rba.authentication;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.util.EnumMap;
import java.util.Map;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.model.EventMetadata;
import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.ScoringGate;
import de.jlu.rba.model.UserAgentFeatures;
import de.jlu.rba.model.LoginContext;
import de.jlu.rba.userAgent.UserAgentAnalyzer;
import de.jlu.rba.userAgent.UserAgentAnalyzerComponent;

public class RbaAuthenticator implements Authenticator {

   private static final Logger logger = Logger.getLogger(RbaAuthenticator.class);

   private final RbaFeatureExtractor featureExtractor;
   private final UserAgentAnalyzerComponent userAgentComponent;
   private final GeoIpComponent geoIpComponent;

   public RbaAuthenticator(RbaFeatureExtractor featureExtractor, UserAgentAnalyzerComponent userAgentComponent,
         GeoIpComponent geoIpComponent) {
      this.featureExtractor = featureExtractor;
      this.userAgentComponent = userAgentComponent;
      this.geoIpComponent = geoIpComponent;
   }

   @Override
   public void authenticate(AuthenticationFlowContext context) {

      KeycloakSession session = context.getSession();
      RealmModel realm = context.getRealm();
      UserModel user = context.getUser();

      String rawIp = context.getConnection().getRemoteAddr();
      String rawUserAgent = featureExtractor.extractUserAgent(session);
      String realmId = realm.getId();
      String userId = user.getId();
      Instant now = Instant.now();

      ScoringGate gate = new ScoringGate();

      String normalizedIp = featureExtractor.normalizeIpAddress(rawIp);
      UserAgentFeatures userAgentFeatures = resolveUserAgent(rawUserAgent, gate);

      String countryCode = FeatureValues.UNRESOLVED;
      String asn = FeatureValues.UNRESOLVED;

      if (!geoIpComponent.isAvailable()) {
         gate.record(geoIpComponent.source(), "GeoIpComponent unavailable since startup.");
      } else if (!FeatureValues.UNRESOLVED.equals(normalizedIp)) {
         try {
            InetAddress inetAddress = InetAddress.getByName(normalizedIp);
            countryCode = geoIpComponent.getCountryCode(inetAddress);
            asn = geoIpComponent.getAsn(inetAddress);
         } catch (UnknownHostException e) {
            logger.debugf("Could not parse normalized IP to InetAddress: %s", normalizedIp);
         } catch (IOException | GeoIp2Exception e) {
            logger.error("GeoIP database read failure during lookup", e);
            gate.record(geoIpComponent.source(), "GeoIP database lookup execution failed.");
         }
      }

      if (!gate.canScore()) {
         logger.debugf(
               "Risk calculation bypassed due to systemic component failures: %s. Failing closed by denying login.",
               gate.getFailures());
         context.failure(AuthenticationFlowError.INTERNAL_ERROR);
         return;
      }

      LoginContext loginContext = assemble(normalizedIp, rawUserAgent, userAgentFeatures.browser(),
            userAgentFeatures.os(), userAgentFeatures.deviceType(), countryCode, asn, realmId, userId, now);

      logger.debugf("RBA-Audit -> realm=%s user=%s ctx=%s", realm.getName(), user.getUsername(), loginContext);
      context.success();
   }

   static LoginContext assemble(String normalizedIp, String rawUserAgent, String browser, String os, String deviceType,
         String countryCode, String asn, String realmId, String userId, Instant now) {

      Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);
      values.put(FeatureKey.IP_COUNTRY, countryCode);
      values.put(FeatureKey.IP_ASN, asn);
      values.put(FeatureKey.UA_BROWSER, browser);
      values.put(FeatureKey.UA_DEVICE_TYPE, deviceType);
      values.put(FeatureKey.UA_OS, os);
      values.put(FeatureKey.IP_ADDRESS, normalizedIp);
      values.put(FeatureKey.UA_STRING, rawUserAgent);

      return new LoginContext(new FeatureValues(values), new EventMetadata(realmId, userId, now));
   }

   private UserAgentFeatures resolveUserAgent(String rawUserAgent, ScoringGate gate) {
      if (!userAgentComponent.isAvailable()) {
         gate.record(userAgentComponent.source(), "UserAgentAnalyzer unavailable since startup.");
         return null;
      }

      try {
         UserAgentAnalyzer analyzer = userAgentComponent.getAnalyzer()
               .orElseThrow(() -> new IllegalStateException("UserAgentAnalyzer component"));
         return analyzer.analyze(rawUserAgent);
      } catch (Exception e) {
         logger.error("UserAgent analysis failure", e);
         gate.record(userAgentComponent.source(), "UserAgent analysis execution failed.");
         return null;
      }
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