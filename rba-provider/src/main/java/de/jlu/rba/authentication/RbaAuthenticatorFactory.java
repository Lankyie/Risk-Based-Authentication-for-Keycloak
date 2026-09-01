package de.jlu.rba.authentication;

import java.io.File;
import java.io.IOException;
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

import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.geoIp.GeoIpService;
import de.jlu.rba.userAgent.DeviceTypeResolver;
import de.jlu.rba.userAgent.UserAgentAnalyzer;
import de.jlu.rba.userAgent.UserAgentAnalyzerComponent;
import de.jlu.rba.userAgent.UserAgentParserAdapter;
import de.jlu.rba.userAgent.UserAgentSanitizer;
import ua_parser.Parser;

public class RbaAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "rba-authenticator";
    private static final Logger logger = Logger.getLogger(RbaAuthenticatorFactory.class);
    
    static final Requirement[] requirementChoices = { Requirement.REQUIRED, Requirement.DISABLED };
    private static final RbaFeatureExtractor FEATURE_EXTRACTOR = new RbaFeatureExtractor();
    private static UserAgentAnalyzerComponent userAgentComponent;
    private static GeoIpComponent geoIpComponent;
    private static GeoIpService geoIpService;

    @Override
    public Authenticator create(KeycloakSession session) {
        return new RbaAuthenticator(FEATURE_EXTRACTOR, userAgentComponent, geoIpComponent);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init(Scope config) {
        try {
            UserAgentAnalyzer analyzer = new UserAgentAnalyzer(new UserAgentSanitizer(),
                    new UserAgentParserAdapter(new Parser()), new DeviceTypeResolver());
            userAgentComponent = new UserAgentAnalyzerComponent(analyzer, true);
            logger.info("UserAgentAnalyzer successfully initialized.");
        } catch (Throwable t) {
            logger.error("Failed to initialize UserAgentAnalyzer.", t);
            userAgentComponent = new UserAgentAnalyzerComponent(null, false);
        }

        try {
            File countryFile = new File(
                    config.get("country-db-path", "/opt/keycloak/data/geoip/GeoLite2-Country.mmdb"));
            File asnFile = new File(config.get("asn-db-path", "/opt/keycloak/data/geoip/GeoLite2-ASN.mmdb"));

            geoIpService = GeoIpService.open(countryFile, asnFile);
            geoIpComponent = new GeoIpComponent(geoIpService, true);
            logger.info("GeoIpService successfully initialized.");
            
        } catch (Throwable t) {
            logger.error("Failed to initialize GeoIpService.", t);
            geoIpComponent = new GeoIpComponent(null, false);
        }
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public String getDisplayType() {
        return "Risk-based Authentication";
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
        return "Calculates a risk score based on user and network parameters and dynamically requires MFA or blocks the login attempt depending on the risk score and thresholds";
    }

    @Override
    public void close() {
        if (geoIpService != null) {
            geoIpService.close();
        }
    }
}