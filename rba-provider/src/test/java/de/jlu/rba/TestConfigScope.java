package de.jlu.rba;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import org.keycloak.Config;

public final class TestConfigScope implements Config.Scope {

    private final Map<String, String> values = new HashMap<>();

    public TestConfigScope with(String key, String value) {
        values.put(key, value);
        return this;
    }

    public TestConfigScope withInt(String key, int value) {
        return with(key, Integer.toString(value));
    }

    public TestConfigScope withLong(String key, long value) {
        return with(key, Long.toString(value));
    }

    public TestConfigScope withBoolean(String key, boolean value) {
        return with(key, Boolean.toString(value));
    }

    @Override
    public String get(String key) {
        return values.get(key);
    }

    @Override
    public String get(String key, String defaultValue) {
        return values.getOrDefault(key, defaultValue);
    }

    @Override
    public String[] getArray(String key) {
        String value = values.get(key);
        return value == null ? null : value.split(",");
    }

    @Override
    public Integer getInt(String key) {
        String value = values.get(key);
        return value == null ? null : Integer.valueOf(value);
    }

    @Override
    public Integer getInt(String key, Integer defaultValue) {
        String value = values.get(key);
        return value == null ? defaultValue : Integer.valueOf(value);
    }

    @Override
    public Long getLong(String key) {
        String value = values.get(key);
        return value == null ? null : Long.valueOf(value);
    }

    @Override
    public Long getLong(String key, Long defaultValue) {
        String value = values.get(key);
        return value == null ? defaultValue : Long.valueOf(value);
    }

    @Override
    public Boolean getBoolean(String key) {
        String value = values.get(key);
        return value == null ? null : Boolean.valueOf(value);
    }

    @Override
    public Boolean getBoolean(String key, Boolean defaultValue) {
        String value = values.get(key);
        return value == null ? defaultValue : Boolean.valueOf(value);
    }

    @Override
    public Config.Scope scope(String... scope) {
        return this;
    }

    @Override
    public Set<String> getPropertyNames() {
        return Set.copyOf(values.keySet());
    }

    public Config.Scope root() {
        return this;
    }
}