package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.keycloak.Config;

class RttConfigTest {

    @Test
    void resolveFromSourceReturnsTrueWhenSourceIsTrue() {
        Config.Scope source = mock(Config.Scope.class);
        Config.Scope own = mock(Config.Scope.class);
        when(source.getBoolean(RttConfig.KEY_RTT_ENABLED, false)).thenReturn(true);

        assertTrue(RttConfig.resolveFromSource(source, own, "authenticator/rba-rtt-prepare"));
    }

    @Test
    void resolveFromSourceReturnsFalseWhenSourceIsFalse() {
        Config.Scope source = mock(Config.Scope.class);
        Config.Scope own = mock(Config.Scope.class);
        when(source.getBoolean(RttConfig.KEY_RTT_ENABLED, false)).thenReturn(false);

        assertFalse(RttConfig.resolveFromSource(source, own, "authenticator/rba-rtt-prepare"));
    }

    @Test
    void resolveFromSourceIgnoresConflictingOwnScope() {
        Config.Scope sourceFalse = mock(Config.Scope.class);
        Config.Scope ownTrue = mock(Config.Scope.class);
        when(sourceFalse.getBoolean(RttConfig.KEY_RTT_ENABLED, false)).thenReturn(false);
        when(ownTrue.get(RttConfig.KEY_RTT_ENABLED)).thenReturn("true");

        assertFalse(RttConfig.resolveFromSource(sourceFalse, ownTrue, "realm-restapi-extension/rba-rtt"));
    }

    @Test
    void resolvePrimaryUsesAuthenticatorScopeWithFalseDefault() {
        Config.Scope unset = mock(Config.Scope.class);
        when(unset.getBoolean(eq(RttConfig.KEY_RTT_ENABLED), anyBoolean()))
                .thenAnswer(inv -> inv.getArgument(1));
        assertFalse(RttConfig.resolvePrimary(unset));

        Config.Scope enabled = mock(Config.Scope.class);
        when(enabled.getBoolean(RttConfig.KEY_RTT_ENABLED, false)).thenReturn(true);
        assertTrue(RttConfig.resolvePrimary(enabled));
    }

    @Test
    void resolveFromSourceReturnsFalseWhenSourceIsUnset() {
        Config.Scope unsetSource = mock(Config.Scope.class);
        Config.Scope own = mock(Config.Scope.class);
        when(unsetSource.getBoolean(eq(RttConfig.KEY_RTT_ENABLED), anyBoolean()))
                .thenAnswer(inv -> inv.getArgument(1));

        assertFalse(RttConfig.resolveFromSource(unsetSource, own, "authenticator/rba-rtt-prepare"));
    }
}