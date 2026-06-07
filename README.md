# cloudstack-oidc-plugin

A `UserOAuth2Authenticator` plugin that adds generic OpenID Connect login to
Apache CloudStack, alongside the built-in Google and GitHub providers.

It does not target any specific identity provider. Given an issuer URL, it
fetches that issuer's `/.well-known/openid-configuration` discovery document
at runtime and uses whatever `token_endpoint` and `userinfo_endpoint` it
advertises. Any provider that implements OpenID Connect Discovery (Keycloak,
Authentik, Authelia, PocketID, Okta, Azure AD, Google Workspace, ...) works
without code changes.

The user's email is taken from the `email` claim of the userinfo response.

## Installing

Drop `cloudstack-oidc-plugin.jar` (built by CI, attached to the `latest`
release) into `/usr/share/cloudstack-management/lib/` and restart the
management server. CloudStack's Spring module loader merges
`META-INF/cloudstack/oauth2/*.xml` from every jar on the classpath into one
`oauth2` module context, so no rebuild of CloudStack itself is required.

## Configuring

1. Set the `OIDC_ISSUER_URL` environment variable on the management server to
   your provider's issuer URL, e.g. `https://idp.example.com`. This is the
   only thing the plugin reads from the environment; everything else comes
   from standard discovery plus the provider record described below.

2. Register an OAuth2/OIDC client application on your identity provider with
   a redirect URI of `https://<your-cloudstack-host>/client/oauth2`
   (CloudStack's fixed OAuth2 callback path), and note the client ID and
   client secret it gives you.

3. Register the provider with CloudStack itself (there is currently no UI for
   this, so it is done via the `registerOauthProvider` API):

   ```sh
   curl -G "https://<your-cloudstack-host>/client/api" \
     --data-urlencode "command=registerOauthProvider" \
     --data-urlencode "provider=oidc" \
     --data-urlencode "description=OpenID Connect" \
     --data-urlencode "clientid=<client id from step 2>" \
     --data-urlencode "secretkey=<client secret from step 2>" \
     --data-urlencode "redirecturi=https://<your-cloudstack-host>/client/oauth2" \
     --data-urlencode "response=json" \
     [... your usual signed-request / session auth parameters ...]
   ```

4. Add `oidc` to the `user.oauth2.providers.order` global setting (alongside
   `google`/`github` if those are also enabled) and restart the management
   server so `RegistryLifecycle` picks up the new provider.

## Building locally

```sh
./build.sh
```

This downloads the `cloudstack-management` package matching `CS_SUITE`/
`CS_VERSION` (defaults: `noble`/`4.22`) from `download.cloudstack.org`,
extracts its bundled jar to compile and run against, and produces
`dist/cloudstack-oidc-plugin.jar`.
