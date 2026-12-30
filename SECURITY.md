# Security Policy

## Supported versions

The extension is developed as part of a master's thesis and maintained by one person. Security fixes are made for the latest release and the `main` branch, on a best-effort basis. Support of the extension will scale with growing use.

## Reporting a vulnerability

Do not report vulnerabilities in public issues, discussions or pull requests. Report them privately:
- through GitHub: [Report a vulnerability](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/security/advisories/new)
- or by email to rba-security@proton.me

Send one vulnerability per report and include:
- the extension version from the startup line `RBA initialized: version=…`, or the commit, and the Keycloak version
- the configuration: the log line `RBA step effective: …` with engine, thresholds and TOFU settings, RTT on or off, reverse proxy setup
- the steps to reproduce and the expected impact

Vulnerabilities in Keycloak itself belong to the Keycloak project. Report them as described in [Keycloak's security policy](https://github.com/keycloak/keycloak/blob/main/SECURITY.md). Report vulnerabilities in bundled libraries to their maintainers.

## Response and disclosure

You receive an acknowledgement within 7 days. A confirmed vulnerability is fixed in a private security advisory. The advisory is published together with the fix and credits the reporter, unless they prefer otherwise. This project follows a 60-day disclosure timeline, counted from the report.

## Scope

In scope, for example:
- A login is allowed, or escalated less than the configured engine and thresholds require, by any means other than reproducing the user's own login context.
- A login is allowed without a second factor although a risk source has failed ([failure handling](docs/ARCHITECTURE.md#51-failure-handling)).
- A client sets a value that the extension measures or derives itself, such as the client address past Keycloak's proxy configuration, the round-trip time or the login time.
- Login history or statistics of one realm affect the decisions in another realm.
- Stored login history or statistics become readable or modifiable without access to Keycloak's database.
- Injection or denial of service through request data the extension processes, such as the User-Agent, form fields or the RTT endpoint.

Known limitations, not vulnerabilities:
- An attacker who reproduces the user's network, country, ASN, browser and device. Risk-based authentication cannot tell them apart from the user.
- The User-Agent is set by the client. A client can make its round-trip time appear longer, but not shorter than its actual network distance.
- Logins continued through an existing SSO session are not scored. Protecting a running session, for example against a stolen session cookie, is currently out of scope.
- A rejection does not count towards Keycloak's brute-force protection. Over many attempts, the missing lockout tells an attacker that the password is correct ([login path](docs/ARCHITECTURE.md#32-login-path)).
- A user without a second factor who is asked for one is led to OTP enrolment, which anyone holding the password can complete ([README, New users](README.md#new-users-tofu)).
- Forged client addresses behind a reverse proxy that passes client-supplied forwarding headers ([README, Reverse proxy and client IP](README.md#reverse-proxy-and-client-ip)).
- Attacks that rely on knowing the bundled FNN model, which is public.
- Attacks that require administrative access to Keycloak, its database or its host.
