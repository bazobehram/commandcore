package app.commandcore.ownerapproval;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Pure, one-use native OAuth PKCE protocol boundary. Configuration must be
 * independently provisioned, never taken from a review link or browser response.
 * No network, browser activity, credential storage or registration occurs here.
 */
final class ApprovalPkce {
    static final String SCOPE = "commandcore:owner-approval";
    private static final long LIFETIME_MS = 300_000;
    private static final SecureRandom RANDOM = new SecureRandom();

    static final class Config {
        final URI issuer, authorize, token, redirect;
        final String clientId, targetParameter, target;

        Config(String issuer, String authorize, String token, String redirect,
               String clientId, String targetParameter, String target) {
            this.issuer = cleanHttps(issuer);
            this.authorize = cleanHttps(authorize);
            this.token = cleanHttps(token);
            this.redirect = cleanHttps(redirect);
            if (!sameOrigin(this.issuer, this.authorize) || !sameOrigin(this.issuer, this.token)
                || this.authorize.equals(this.token)
                || this.redirect.getRawPath().isEmpty()
                || "/".equals(this.redirect.getRawPath())
                || clientId == null || !clientId.matches("[A-Za-z0-9._~-]{1,256}")
                || !Set.of("audience", "resource").contains(targetParameter))
                throw new IllegalArgumentException("Invalid independently configured OAuth client");
            cleanHttps(target);
            this.clientId = clientId;
            this.targetParameter = targetParameter;
            this.target = target;
        }
    }

    private final Config config;
    private final long started;
    private String verifier;
    private final String state;
    private boolean consumed;

    private ApprovalPkce(Config config, long monotonicMs) {
        if (config == null || monotonicMs < 0) throw new IllegalArgumentException("Invalid OAuth context");
        this.config = config;
        this.started = monotonicMs;
        this.verifier = random();
        this.state = random();
    }

    static ApprovalPkce start(Config config, long monotonicMs) {
        return new ApprovalPkce(config, monotonicMs);
    }

    synchronized URI authorizationUrl(long monotonicMs) {
        checkLive(monotonicMs);
        Map<String,String> query = new LinkedHashMap<>();
        query.put("response_type", "code");
        query.put("client_id", config.clientId);
        query.put("redirect_uri", config.redirect.toASCIIString());
        query.put("scope", SCOPE);
        query.put("code_challenge_method", "S256");
        query.put("code_challenge", challenge(verifier));
        query.put("state", state);
        query.put(config.targetParameter, config.target);
        return URI.create(config.authorize.toASCIIString() + "?" + form(query));
    }

    /**
     * Accept only the independently registered HTTPS callback and matching state.
     * A valid callback consumes the pending flow before any token exchange.
     * A failed/ambiguous exchange starts a new authorization; never retry code.
     */
    synchronized Exchange acceptCallback(String callback, long monotonicMs) {
        checkLive(monotonicMs);
        if (callback == null || callback.length() > 8192)
            throw new IllegalArgumentException("Invalid callback");
        int queryAt = callback.indexOf('?');
        if (queryAt < 0 || !callback.substring(0, queryAt).equals(config.redirect.toASCIIString())
            || callback.indexOf('#') >= 0)
            throw new IllegalArgumentException("Wrong callback");
        Map<String,String> params = parameters(callback.substring(queryAt + 1));
        if (!constantEqual(state, params.get("state"))
            || (params.containsKey("iss") && !config.issuer.toASCIIString().equals(params.get("iss"))))
            throw new IllegalArgumentException("OAuth state or issuer mismatch");
        consumed = true;
        String oneUseVerifier = verifier;
        verifier = null;
        if (!params.keySet().stream().allMatch(Set.of("code", "state", "iss")::contains)
            || !safeCode(params.get("code")))
            throw new IllegalArgumentException("Authorization not completed");
        Map<String,String> body = new LinkedHashMap<>();
        body.put("grant_type", "authorization_code");
        body.put("client_id", config.clientId);
        body.put("redirect_uri", config.redirect.toASCIIString());
        body.put("code", params.get("code"));
        body.put("code_verifier", oneUseVerifier);
        // Auth server configuration, not a value obtained from the callback.
        body.put(config.targetParameter, config.target);
        return new Exchange(config.token, form(body), monotonicMs,
            config.redirect.getScheme() + "://" + config.redirect.getRawAuthority());
    }

    synchronized void cancel() {
        consumed = true;
        verifier = null;
    }

    private void checkLive(long now) {
        if (consumed || verifier == null || now < started || now - started >= LIFETIME_MS) {
            cancel();
            throw new IllegalStateException("OAuth flow expired or consumed");
        }
    }

    static final class Exchange {
        final URI endpoint;
        final String resourceOrigin;
        private String form;
        private final long issued;
        private Exchange(URI endpoint, String form, long issued,String resourceOrigin) {
            this.endpoint = endpoint;
            this.resourceOrigin = resourceOrigin;
            this.form = form;
            this.issued = issued;
        }
        synchronized String takeForm(long now) {
            String result = form;
            form = null;
            if (result == null || now < issued || now - issued >= 60_000)
                throw new IllegalStateException("OAuth exchange expired or consumed");
            return result;
        }
    }

    private static URI cleanHttps(String value) {
        try {
            if (value == null || value.length() > 2048 || !value.matches("[\\x21-\\x7e]+")
                || value.indexOf((char)92) >= 0 || value.indexOf('%') >= 0)
                throw new IllegalArgumentException();
            URI uri = URI.create(value);
            if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null
                || !uri.equals(uri.normalize()) || uri.getRawPath().contains("//"))
                throw new IllegalArgumentException();
            return uri;
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Invalid pinned HTTPS configuration");
        }
    }

    private static boolean sameOrigin(URI a, URI b) {
        return a.getRawAuthority().equals(b.getRawAuthority());
    }

    private static String random() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String challenge(String verifier) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) { throw new IllegalStateException("SHA-256 unavailable"); }
    }

    private static boolean constantEqual(String a, String b) {
        return b != null && MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean safeCode(String code) {
        return code != null && code.length() <= 4096 && code.matches("[\\x21-\\x7e]+");
    }

    private static String encode(String value) {
        try { return URLEncoder.encode(value, "UTF-8"); }
        catch (Exception e) { throw new IllegalArgumentException("Invalid OAuth value"); }
    }

    private static String decode(String value) {
        try {
            String result = URLDecoder.decode(value, "UTF-8");
            if (result.indexOf('\uFFFD') >= 0) throw new IllegalArgumentException();
            return result;
        } catch (Exception e) { throw new IllegalArgumentException("Invalid OAuth callback encoding"); }
    }

    private static String form(Map<String,String> values) {
        StringBuilder out = new StringBuilder();
        for (Map.Entry<String,String> item : values.entrySet()) {
            if (out.length() > 0) out.append('&');
            out.append(encode(item.getKey())).append('=').append(encode(item.getValue()));
        }
        return out.toString();
    }

    private static Map<String,String> parameters(String query) {
        Map<String,String> result = new LinkedHashMap<>();
        for (String field : query.split("&", -1)) {
            int eq = field.indexOf('=');
            if (eq <= 0 || result.size() >= 8) throw new IllegalArgumentException("Invalid OAuth callback fields");
            String name = decode(field.substring(0,eq));
            String value = decode(field.substring(eq + 1));
            if (result.putIfAbsent(name,value) != null) throw new IllegalArgumentException("Duplicate OAuth callback field");
        }
        return result;
    }
}
