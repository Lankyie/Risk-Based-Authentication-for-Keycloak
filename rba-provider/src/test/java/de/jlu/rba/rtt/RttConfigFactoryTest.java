package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.Config;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.KeycloakSession;

class RttConfigFactoryTest {

    @AfterEach
    void resetGlobalConfig() {
        Config.init(new Config.SystemPropertiesConfigProvider());
    }

    @Test
    void prepareFactoryReadsAuthoritativeScopeAndIgnoresOwnFlag() {
        initAuthoritativeRttConfig(false);

        Config.Scope conflictingOwnScope = mock(Config.Scope.class);
        when(conflictingOwnScope.get(RttConfig.KEY_RTT_ENABLED)).thenReturn("true");
        when(conflictingOwnScope.getBoolean(RttConfig.KEY_RTT_ENABLED, false)).thenReturn(true);

        RbaRttPrepareAuthenticatorFactory factory = new RbaRttPrepareAuthenticatorFactory();
        factory.init(conflictingOwnScope);

        KeycloakSession session = mock(KeycloakSession.class);
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);

        factory.create(session).authenticate(context);

        verify(context).success();
        verifyNoMoreInteractions(context);
    }

    @Test
    void endpointFactoryReadsAuthoritativeScopeAndIgnoresOwnFlag() {
        initAuthoritativeRttConfig(false);

        Config.Scope conflictingOwnScope = mock(Config.Scope.class);
        when(conflictingOwnScope.get(RttConfig.KEY_RTT_ENABLED)).thenReturn("true");
        when(conflictingOwnScope.getBoolean(RttConfig.KEY_RTT_ENABLED, false)).thenReturn(true);

        RttEndpointFactory disabledFactory = new RttEndpointFactory();
        disabledFactory.init(conflictingOwnScope);

        KeycloakSession session = mock(KeycloakSession.class);
        assertNull(disabledFactory.create(session).getResource());

        initAuthoritativeRttConfig(true);
        RttEndpointFactory enabledFactory = new RttEndpointFactory();
        enabledFactory.init(mock(Config.Scope.class));

        assertNotNull(enabledFactory.create(session).getResource());
    }

    private static void initAuthoritativeRttConfig(boolean enabled) {
        Config.ConfigProvider provider = mock(Config.ConfigProvider.class);
        Config.Scope authoritativeScope = mock(Config.Scope.class);
        when(authoritativeScope.getBoolean(RttConfig.KEY_RTT_ENABLED, false)).thenReturn(enabled);
        when(provider.scope(RttConfig.SOURCE_SPI, RttConfig.SOURCE_PROVIDER))
                .thenReturn(authoritativeScope);
        Config.init(provider);
    }
}