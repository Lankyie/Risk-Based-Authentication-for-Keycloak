(function () {
    if (window.__rbaRtt) {
        return;
    }

    window.__rbaRtt = true;

    if (typeof window.fetch !== 'function' || typeof window.AbortController !== 'function') {
        return;
    }

    var FINAL_HEADER = 'rba-rtt-final';
    var TIMEOUT_MS = 2000;
    var FIELD_NAME = 'rba-rtt-nonce';

    async function round(url) {
        var controller = new AbortController();
        var timeout = setTimeout(function () {
            controller.abort();
        }, TIMEOUT_MS);

        try {
            var response = await fetch(url, {
                cache: 'no-store',
                signal: controller.signal
            });
            var body = await response.text();

            return {
                status: response.status,
                final: response.headers.get(FINAL_HEADER) !== null,
                body: body
            };
        } finally {
            clearTimeout(timeout);
        }
    }

    function realmBasePath() {
        var match = location.pathname.match(/^(.*?\/realms\/[^/]+)/);

        if (!match) {
            return null;
        }

        return match[1] + '/rba-rtt/';
    }

    async function prepare() {
        try {
            var base = realmBasePath();

            if (!base) {
                return;
            }

            var passwordInput = document.querySelector('form#kc-form-login input[type="password"], form[action*="login-actions/authenticate"] input[type="password"]');
            var form = passwordInput ? passwordInput.closest('form') : null;

            if (!form) {
                return;
            }

            var step = await round(base + 'start');

            if (step.status !== 200) {
                return;
            }

            var field = document.createElement('input');
            field.type = 'hidden';
            field.name = FIELD_NAME;
            field.value = step.body;
            form.appendChild(field);

            while (true) {
                step = await round(base + encodeURIComponent(field.value));

                if (step.status !== 200) {
                    return;
                }

                field.value = step.body;

                if (step.final) {
                    return;
                }
            }
        } catch (e) {
            console.debug('rba-rtt prepare failed', e);
        }
    }

    function onReady() {
        prepare().catch(function () {
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', onReady, { once: true });
    } else {
        onReady();
    }
})();