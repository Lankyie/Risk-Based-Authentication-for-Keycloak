# Engines

An engine computes the risk score of a login from its features ([FEATURES.md](FEATURES.md)), the user's history and the realm statistics. The extension ships three engines: SIMPLE, EXTEND and FNN. The engine for users past the TOFU phase is set with `rba-model` in the [settings of the risk step](../README.md#risk-step-settings). The README section [Choosing an engine](../README.md#choosing-an-engine) explains when to use which. This page explains how each engine computes its score and how the score becomes a decision.

## From score to decision

Every engine returns a score $s \in [0, 1]$. The thresholds turn it into a decision, the same way for every engine:

```math
\text{decision}(s) =
\begin{cases}
\texttt{REJECT} & \text{if rejection is activated and } s \geq \theta_{\text{reject}} \\
\texttt{MFA}    & \text{if } s \geq \theta_{\text{MFA}} \\
\texttt{ALLOW}  & \text{otherwise}
\end{cases}
```

| Symbol | Configuration key | Default |
|---|---|---|
| $\theta_{\text{MFA}}$ | `risk-threshold-mfa` | `0.5` |
| $\theta_{\text{reject}}$ | `risk-threshold-reject-logins` | `0.8` |
| rejection activated | `risk-threshold-reject-logins-activated` | `false` |

$\theta_{\text{MFA}}$ must lie in $[0.10, 0.99]$. With rejection activated, $\theta_{\text{reject}}$ must lie in the same range and be greater than $\theta_{\text{MFA}}$. Otherwise the login is not scored and is escalated ([ARCHITECTURE.md](ARCHITECTURE.md#51-failure-handling)). A score outside $[0, 1]$ is treated as a scoring failure, and the login gets `MFA`.

The engines produce different score distributions. A threshold that suits EXTEND does not suit FNN. Re-tune the thresholds after switching the engine.

In the TOFU phase with `tofu-mode=SIMPLE`, new users are scored by SIMPLE against `tofu-risk-threshold-mfa` (default `0.5`). This path never rejects, because a regular user on a new device in a new network already reaches the maximum score.

## SIMPLE

SIMPLE checks whether the IP address and the User-Agent string of the login occur in the user's history $H_u$:

```math
s = \frac{1}{2} \Big( \mathbf{1}\left[\, \text{ip} \notin H_u \,\right] + \mathbf{1}\left[\, \text{ua} \notin H_u \,\right] \Big) \in \{0,\ 0.5,\ 1\}
```

The User-Agent string is compared by its hash. The sentinel never matches. SIMPLE uses no realm statistics, no weights and no round-trip time. With `rtt-enabled=true` the measurement is stored, but it does not reach the score, and a WARN is logged together with the settings of the step.

Each decision can be traced to the two comparisons. The score has only three values and does not reflect how common a value is in the realm.

Event detail `rba-model`: `SIMPLE`. Based on the exact-match model described by Wiefling et al. [1, Appendix E].

## Likelihoods

EXTEND and FNN do not compare values directly. They estimate how likely the value $v$ of a feature is on two sides:

- **local:** in the user's history, that is, the user's rows in the statistics window, newest first, at most `max-history-rows`
- **global:** in the realm statistics of the last rebuild

Both sides cover the same window ([ARCHITECTURE.md](ARCHITECTURE.md#53-concurrency)). On each side the estimate is

```math
p(v) =
\begin{cases}
\dfrac{c(v)}{n + M} & \text{if } c(v) > 0 \\[8pt]
\dfrac{1}{n + M}    & \text{if } c(v) = 0 \text{ and the side is smoothed} \\[8pt]
0                   & \text{if } c(v) = 0 \text{ and the side is not smoothed}
\end{cases}
```

| Symbol | Meaning |
|---|---|
| $c(v)$ | number of rows with value $v$ |
| $n$ | number of rows in which the feature is resolved |
| $M$ | unseen mass, the weight reserved for values not seen yet. $M = 0$ on a side that is not smoothed |

The sentinel always has $c(v) = 0$. A value that cannot be resolved therefore counts as never seen.

The unseen mass is derived from the number of distinct values $|V_g|$ of related features, counted on the same side. The two engines use different models:

| Engine | Unseen mass | Example |
|---|---|---|
| EXTEND | $M(f) = 1 + \sum_{g \text{ below } f} \lvert V_g \rvert$ | $M(\text{ip}) = 1 + \lvert V_{\text{country}} \rvert + \lvert V_{\text{asn}} \rvert$ |
| FNN | $M(f) = \max\left(1,\ \lvert V_{\text{next}(f)} \rvert\right)$ | $M(\text{ip}) = \lvert V_{\text{asn}} \rvert$ |

For FNN, $\text{next}(f)$ is the next coarser feature in the chains `ip_address → ip_asn → ip_country` and `ua_string → ua_browser → ua_os → ua_device_type`. The coarsest features and the RTT bucket have $M = 1$.

## EXTEND

EXTEND is the default engine. It compares, per feature, how likely the login's value is in the realm and in the user's history, and adds a term for the user's share of logins.

**Feature likelihood.** A top feature is combined with its sub-features. For the IP address, for example, the login's address is also judged through its ASN and its country:

```math
L(f) = w_f \, p(f) + \sum_{g \in \text{sub}(f)} w_g \, p(f \mid g) \, p(g),
\qquad
p(f \mid g) = \frac{c(f, g)}{c(g) + M_g}
```

$c(f, g)$ counts the rows in which both values occur together. $M_g$ is one plus the number of distinct values that occur under the value of $g$. The conditional term $p(f \mid g)$ is always smoothed (with $c(f,g) = 0$ it becomes $1 / (c(g) + M_g)$). The marginal $p(g)$ is never smoothed. The first term $p(f)$ is smoothed on the global side and not on the local side. The weights of a feature sum to 1, which is checked at startup.

| Top feature $f$ | $w_f$ | Sub-features $g$ with $w_g$ |
|---|---|---|
| IP address | 0.6 | ASN 0.3, country 0.1 |
| User-Agent string | 0.5387 | browser 0.2680, OS 0.1882, device type 0.0051 |
| RTT bucket, only with `rtt-enabled=true` | 1.0 | — |

The weights combine several estimates of the same likelihood. They are not risk weights. A statement such as "the ASN contributes 30 % of the score" misreads them.

**Score.** EXTEND sums the log ratios of the global and the local likelihood over the top features and adds the user's share of logins:

```math
r = \sum_{f}
\begin{cases}
\ln L_{\text{global}}(f) - \ln L_{\text{local}}(f) & \text{if } L_{\text{local}}(f) > 0 \\
\ln 4 & \text{if } L_{\text{local}}(f) = 0
\end{cases}
\; - \ln \lvert U \rvert - \ln \frac{n_u}{N}
```

| Symbol | Meaning |
|---|---|
| $\lvert U \rvert$ | number of users with rows in the statistics window |
| $n_u$ | number of the user's rows that were loaded |
| $N$ | number of rows in the statistics window |

$R = e^{r}$ is a likelihood ratio: how much more likely the login is under the model of an attacker, who picks a user at random and has the realm's typical values, than under the model of the user. The score maps $R$ to $[0, 1]$:

```math
s = \frac{1}{1 + e^{-(r - m)/k}}, \qquad m = 0,\ k = 1 \quad\Rightarrow\quad s = \frac{R}{1 + R}
```

| Threshold | 0.5 | 0.8 | 0.9 |
|---|---|---|---|
| Ratio $R$ | 1 | 4 | 9 |

The mapping is monotone. It changes what a threshold means, not the order of logins.

**Behaviour worth knowing:**
- A value the user has never shown contributes the fixed term $\ln 4$, whatever its frequency in the realm. A value the user has shown rarely has no such cap. In a large realm, a completely new value can therefore score lower than a rare one. The same applies to a new User-Agent that shares only a coarse feature with the history: a single login from one phone can raise the score of every other phone, because the device type is then no longer completely new.
- With `rtt-enabled=true`, a login without a measurement has no local RTT likelihood and gets the $\ln 4$ term. Users who block JavaScript score higher.
- The resolution of the score grows with the number of rows in the realm. The same threshold behaves differently in a small and in a large realm.
- EXTEND needs at least one row and one user in the window, and the user's rows must not exceed the realm's rows. Otherwise the login ends as `SCORING_FAILED` and gets `MFA`. A user without rows would score 1. Behind TOFU this does not occur, because users without rows always get `MFA`.

Event detail `rba-model`: `EXTEND`. Based on the likelihood ratio of Freeman et al. [3], with the feature hierarchy and weights of Wiefling et al. [1].

## FNN

FNN uses the same likelihood estimation as EXTEND, without the hierarchy, the weights and the $\ln 4$ term. Both sides are smoothed, with the FNN unseen mass. A neural network combines the likelihoods into the score.

The network has 16 inputs, in this order:

| Inputs | Content |
|---|---|
| 1 to 7 | local likelihood $p_{\text{local}}$ of `ip_address`, `ip_asn`, `ip_country`, `ua_string`, `ua_browser`, `ua_os`, `ua_device_type` |
| 8 to 14 | global likelihood $p_{\text{global}}$ of the same seven features |
| 15 | $n_u / N$, the user's share of logins |
| 16 | $1 / \lvert U \rvert$ |

```math
h_0 = x \in \mathbb{R}^{16}, \qquad
h_i = \varphi\!\left(W_i h_{i-1} + b_i\right) \in \mathbb{R}^{48} \ \ (i = 1, \dots, 5), \qquad
s = \sigma\!\left(w_6^{\top} h_5 + b_6\right)
```

$\varphi(z) = \max(z,\ 0.3\,z)$ is a leaky ReLU, and $\sigma$ is the logistic function. The network has 10 273 parameters. FNN does not use the round-trip time. With `rtt-enabled=true` the measurement is stored, but it does not reach the score, and a WARN is logged together with the settings of the step.

**Bundled model.** The weights are a text resource in the JAR named `fnn-rba-rotter-2025`. A header names the model, its source hash, the inputs and their order, the parameter count, the activations and the layers. The matrices follow. The topology is defined in the code, and the file only fills it. At every startup, whichever engine is selected, the loader checks the header, the topology, the parameter count, the input order and the file size. Any mismatch stops Keycloak from starting. There is no setting for another model file.

Event detail `rba-model`: `FNN fnn-rba-rotter-2025@<source hash>`, with the source hash `92ed6e94f780782a5486866d32a997fd8a591f078043931bda04aad4510f2ca4`. Based on Rotter et al. [4].

### Limits of the bundled model

Read the README section [Limits of the bundled FNN model](../README.md#limits-of-the-bundled-fnn-model) before selecting this engine. It says what to do about each limit. This section gives the technical background.

**Population.** The likelihoods are computed from your own data. The network only replaces how they are combined, and that combination was trained on another population.

**Realm size.** Inputs 15 and 16 are the most sensitive ones. With the feature likelihoods held at reference values, the score depends on the number of users in the realm as follows:

| Users in realm | 10 000 | 1 000 | 500 | 100 | 50 |
|---|---|---|---|---|---|
| Score | 0.691 | 0.632 | 0.573 | 0.019 | 1.0e-04 |

Below about 500 users the score collapses for every login. The collapse happens before the threshold is applied, so no threshold compensates for it. The log and `rba-score` show six decimal places, so such a score can appear as `0.000000`, even for a login from an unknown country and device.

**Pockets.** A neural network is not monotone in its inputs. It can have pockets, input combinations that score lower than more suspicious ones. With the weights public, an attacker can search for them offline, without login attempts. The victim's own history stays unknown to them, but the realm-wide likelihoods of common browsers, systems and countries are easy to estimate.

## References

Numbering as in the [README](../README.md#citation-and-acknowledgements).

- [1] Wiefling, Jørgensen, Thunem, Lo Iacono: *Pump Up Password Security! Evaluating and Enhancing Risk-Based Authentication on a Real-World Large-Scale Online Service.* ACM TOPS 26(1), 2022. https://doi.org/10.1145/3546069
- [3] Freeman, Jain, Dürmuth, Biggio, Giacinto: *Who Are You? A Statistical Approach to Measuring User Authenticity.* NDSS 2016. https://doi.org/10.14722/ndss.2016.23240
- [4] Rotter, Schwabe, Dürmuth: *That's not you! Applying Neural Networks to Risk-Based Authentication to Detect Suspicious Logins.* AISec '25. https://doi.org/10.1145/3733799.3762970
