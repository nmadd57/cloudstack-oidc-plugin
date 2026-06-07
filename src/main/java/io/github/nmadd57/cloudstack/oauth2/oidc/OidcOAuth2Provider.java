package io.github.nmadd57.cloudstack.oauth2.oidc;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import javax.inject.Inject;

import org.apache.cloudstack.auth.UserOAuth2Authenticator;
import org.apache.cloudstack.oauth2.dao.OauthProviderDao;
import org.apache.cloudstack.oauth2.vo.OauthProviderVO;
import org.apache.commons.lang3.StringUtils;

import com.cloud.utils.component.AdapterBase;
import com.cloud.utils.exception.CloudRuntimeException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * UserOAuth2Authenticator implementation for any standards-compliant
 * OpenID Connect provider.
 *
 * Rather than hard-coding endpoints for a particular vendor, this provider
 * is told only the issuer URL (via the OIDC_ISSUER_URL environment
 * variable) and resolves the token and userinfo endpoints at runtime via
 * the standard discovery document at "{issuer}/.well-known/openid-configuration"
 * (RFC 8414 / OpenID Connect Discovery 1.0). Any provider that publishes
 * this document - Keycloak, Authentik, Authelia, PocketID, Okta, Azure AD,
 * Google Workspace, etc. - works without code changes.
 */
public class OidcOAuth2Provider extends AdapterBase implements UserOAuth2Authenticator {

    public static final String ISSUER_URL_ENV_VAR = "OIDC_ISSUER_URL";

    private static final String EMAIL_CLAIM = "email";
    private static final String DISCOVERY_PATH = "/.well-known/openid-configuration";

    @Inject
    private OauthProviderDao oauthProviderDao;

    private volatile String tokenEndpoint;
    private volatile String userInfoEndpoint;

    // This bean is a process-wide singleton shared by every concurrent login,
    // so the token from one user's exchange must never be visible to another's
    // getUserEmailAddress() call. ThreadLocal confines it to the single request
    // thread that runs the whole verifyCodeAndFetchEmail()/verifyUser() chain.
    private final ThreadLocal<String> accessToken = new ThreadLocal<>();

    @Override
    public String getName() {
        return "oidc";
    }

    @Override
    public String getDescription() {
        return "Generic OpenID Connect provider";
    }

    @Override
    public boolean verifyUser(String email, String secretCode) {
        if (StringUtils.isAnyEmpty(email, secretCode)) {
            throw new CloudRuntimeException("Either email or secret code is empty");
        }

        OauthProviderVO providerVO = oauthProviderDao.findByProvider(getName());
        if (providerVO == null) {
            throw new CloudRuntimeException("No OIDC provider has been registered with CloudStack");
        }

        String emailFromProvider = verifyCodeAndFetchEmail(secretCode);
        if (emailFromProvider == null || !emailFromProvider.equalsIgnoreCase(email)) {
            throw new CloudRuntimeException("User authentication failed with the OIDC provider");
        }

        return true;
    }

    @Override
    public String verifyCodeAndFetchEmail(String secretCode) {
        if (StringUtils.isEmpty(secretCode)) {
            throw new CloudRuntimeException("Secret code is empty");
        }

        OauthProviderVO providerVO = oauthProviderDao.findByProvider(getName());
        if (providerVO == null) {
            throw new CloudRuntimeException("No OIDC provider has been registered with CloudStack");
        }

        try {
            accessToken.set(exchangeCodeForToken(providerVO, secretCode));
            return getUserEmailAddress();
        } finally {
            accessToken.remove();
        }
    }

    @Override
    public String getUserEmailAddress() throws CloudRuntimeException {
        String token = accessToken.get();
        if (StringUtils.isEmpty(token)) {
            throw new CloudRuntimeException("No access token available; the OAuth2 code exchange must run first");
        }

        JsonNode userInfo = httpGetJson(resolveUserInfoEndpoint(), token);
        JsonNode emailNode = userInfo.get(EMAIL_CLAIM);
        if (emailNode == null || emailNode.isNull() || StringUtils.isEmpty(emailNode.asText())) {
            throw new CloudRuntimeException("The OIDC provider's userinfo response did not include an email claim");
        }

        return emailNode.asText();
    }

    private String exchangeCodeForToken(OauthProviderVO providerVO, String code) {
        String requestBody = "grant_type=authorization_code"
                + "&code=" + urlEncode(code)
                + "&redirect_uri=" + urlEncode(providerVO.getRedirectUri())
                + "&client_id=" + urlEncode(providerVO.getClientId())
                + "&client_secret=" + urlEncode(providerVO.getSecretKey());

        JsonNode response = httpPostForm(resolveTokenEndpoint(), requestBody);
        JsonNode tokenNode = response.get("access_token");
        if (tokenNode == null || tokenNode.isNull() || StringUtils.isEmpty(tokenNode.asText())) {
            throw new CloudRuntimeException("The OIDC provider's token response did not include an access token");
        }

        return tokenNode.asText();
    }

    /**
     * Endpoints are published by the provider itself and can change between
     * deployments (or rotate over time), so they are discovered lazily and
     * cached for the lifetime of this bean instead of being configured.
     */
    private synchronized void discoverEndpoints() {
        if (tokenEndpoint != null && userInfoEndpoint != null) {
            return;
        }

        String issuer = getIssuerUrl();
        JsonNode discoveryDocument = httpGetJson(issuer + DISCOVERY_PATH, null);

        // OpenID Connect Discovery 1.0 section 4.3 requires that the "issuer"
        // in the document be identical to the URL used to fetch it - this is
        // what stops a different (or compromised) issuer from supplying its
        // own endpoints under our configured identity.
        JsonNode issuerNode = discoveryDocument.get("issuer");
        if (issuerNode == null || !issuer.equals(stripTrailingSlash(issuerNode.asText()))) {
            throw new CloudRuntimeException("The OIDC discovery document at " + issuer + DISCOVERY_PATH
                    + " declares an issuer that does not match " + ISSUER_URL_ENV_VAR);
        }

        JsonNode tokenEndpointNode = discoveryDocument.get("token_endpoint");
        JsonNode userInfoEndpointNode = discoveryDocument.get("userinfo_endpoint");
        if (tokenEndpointNode == null || userInfoEndpointNode == null) {
            throw new CloudRuntimeException("The OIDC discovery document at " + issuer + DISCOVERY_PATH
                    + " is missing token_endpoint or userinfo_endpoint");
        }

        tokenEndpoint = tokenEndpointNode.asText();
        userInfoEndpoint = userInfoEndpointNode.asText();
    }

    private String resolveTokenEndpoint() {
        discoverEndpoints();
        return tokenEndpoint;
    }

    private String resolveUserInfoEndpoint() {
        discoverEndpoints();
        return userInfoEndpoint;
    }

    private String getIssuerUrl() {
        String issuer = System.getenv(ISSUER_URL_ENV_VAR);
        if (StringUtils.isEmpty(issuer)) {
            throw new CloudRuntimeException(ISSUER_URL_ENV_VAR + " is not set; the OIDC issuer URL must be configured");
        }

        return stripTrailingSlash(issuer);
    }

    private static String stripTrailingSlash(String url) {
        return url == null ? null : url.replaceAll("/+$", "");
    }

    private JsonNode httpGetJson(String url, String bearerToken) {
        try {
            HttpURLConnection connection = openConnection(url, "GET");
            if (StringUtils.isNotEmpty(bearerToken)) {
                connection.setRequestProperty("Authorization", "Bearer " + bearerToken);
            }
            return readJsonResponse(connection, url);
        } catch (IOException e) {
            throw new CloudRuntimeException("Failed to call OIDC endpoint " + url + ": " + e.getMessage());
        }
    }

    private JsonNode httpPostForm(String url, String formBody) {
        try {
            HttpURLConnection connection = openConnection(url, "POST");
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            connection.setDoOutput(true);
            try (OutputStream out = connection.getOutputStream()) {
                out.write(formBody.getBytes(StandardCharsets.UTF_8));
            }
            return readJsonResponse(connection, url);
        } catch (IOException e) {
            throw new CloudRuntimeException("Failed to call OIDC endpoint " + url + ": " + e.getMessage());
        }
    }

    private HttpURLConnection openConnection(String url, String method) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
        connection.setRequestMethod(method);
        connection.setRequestProperty("Accept", "application/json");
        connection.setConnectTimeout(10000);
        connection.setReadTimeout(10000);
        return connection;
    }

    private JsonNode readJsonResponse(HttpURLConnection connection, String url) throws IOException {
        int responseCode = connection.getResponseCode();
        boolean ok = responseCode >= 200 && responseCode < 300;

        InputStream stream = ok ? connection.getInputStream() : connection.getErrorStream();
        if (stream == null) {
            throw new CloudRuntimeException("OIDC endpoint " + url + " returned HTTP " + responseCode + " with no response body");
        }

        StringBuilder body = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                body.append(line);
            }
        }

        if (!ok) {
            throw new CloudRuntimeException("OIDC endpoint " + url + " returned HTTP " + responseCode + ": " + body);
        }

        return new ObjectMapper().readTree(body.toString());
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }
}
