package de.jlu.rba.model;

import java.util.Objects;

public record UserAgentFeatures(String browser, String os, String deviceType) {

    public UserAgentFeatures {
        Objects.requireNonNull(browser, "Browser type is not allowed to be null.");
        Objects.requireNonNull(os, "OS type is not allowed to be null.");
        Objects.requireNonNull(deviceType, "Device type is not allowed to be null.");
    }
}
