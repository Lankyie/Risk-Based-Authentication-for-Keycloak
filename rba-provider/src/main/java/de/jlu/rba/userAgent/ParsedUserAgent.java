package de.jlu.rba.userAgent;

import java.util.Set;

import ua_parser.Client;

public class ParsedUserAgent {
    private final Client client;
    private final boolean isEmpty;

    public ParsedUserAgent (Client client) {
        this.client = client;
        this.isEmpty = (client == null);
    }

    public static ParsedUserAgent empty() {
        return new ParsedUserAgent(null);
    }

    public boolean hasBrowser() {
        return !isEmpty && client.userAgent != null && client.userAgent.family != null;
    }

    public String getBrowserFamily() {
        return hasBrowser() ? client.userAgent.family : "Other";
    }

    public String getBrowserMajor() {
        return hasBrowser() ? client.userAgent.major : null;
    }

    public String getBrowserMinor() {
        return hasBrowser() ? client.userAgent.minor : null;
    }

    public boolean hasOs() {
        return !isEmpty && client.os != null && client.os.family != null;
    }

    public String getOsFamily() {
        return hasOs() ? client.os.family : "Other";
    }

    public String getOsMajor() {
        return hasOs() ? client.os.major : null;
    }

    public boolean isSpider() {
        return !isEmpty && client.device != null && "Spider".equalsIgnoreCase(client.device.family);
    }

    public boolean isIos() {
        return "IOS".equalsIgnoreCase(getOsFamily());
    }

    public boolean isIpad() {
        return !isEmpty && client.device != null && "iPad".equalsIgnoreCase(client.device.family);
    }

    public boolean isAndroid() {
        return "Android".equalsIgnoreCase(getOsFamily());
    }

    public boolean isDesktop(Set<String> desktopOsSet){
        String deviceFam = (!isEmpty && client.device != null) ? client.device.family : "";
        return "Desktop".equalsIgnoreCase(deviceFam) || desktopOsSet.contains(getOsFamily());
    }
}