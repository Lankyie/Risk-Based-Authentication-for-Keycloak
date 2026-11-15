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

    function round(url) {
        var controller = new AbortController();
        var timeout = setTimeout(function () {
            controller.abort();
        }, TIMEOUT_MS);

        return fetch(url, {
            cache: 'no-store',
            signal: controller.signal
        }).finally(function () {
            clearTimeout(timeout);
        });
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

            var form = document.querySelector('form#kc-form-login') || document.querySelector('form[action*="login-actions/authenticate"]');

            if (!form) {
                return;
            }

            var response = await round(base + 'start');

            if (response.status !== 200) {
                return;
            }

            var nonce = await response.text();

            var field = document.createElement('input');
            field.type = 'hidden';
            field.name = "rba-rtt-nonce";
            field.value = nonce;
            form.appendChild(field);

            while (true) {
                response = await round(base + encodeURIComponent(field.value));

                if (response.status !== 200) {
                    return;
                }

                field.value = await response.text();

                if (response.headers.get(FINAL_HEADER) !== null) {
                    return;
                }
            }
        } catch (_) {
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