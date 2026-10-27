package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ServiceLoader;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticatorFactory;

import de.jlu.rba.rtt.RbaRttPrepareAuthenticatorFactory;

class AuthenticatorFactoryServiceRegistrationTest {

    @Test
    void registersRbaAuthenticatorFactories() {
        Set<Class<?>> factories = ServiceLoader.load(AuthenticatorFactory.class)
                .stream()
                .map(ServiceLoader.Provider::type)
                .collect(Collectors.toSet());

        assertTrue(factories.contains(RbaAuthenticatorFactory.class));
        assertTrue(factories.contains(RbaRttPrepareAuthenticatorFactory.class));
    }
}
