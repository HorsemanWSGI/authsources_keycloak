# Changelog

## 0.6a1 (unreleased)

Needs authsources 0.7a1.

- `Create`, `Update` and `GroupCreate` have a `check`: it raises `Refused` if the
  username, the email or the name of the group is already taken.
- The actions are refused by a source that is not a `KeycloakSource`, as soon as it
  is created. They used to fail when they were used.

## 0.5 (2026-12-27)

Needs authsources 0.6.

- The actions inherit from their protocols, and `__protocols__` is deduced from
  them. The sources that use these actions work without a change.
- `Preflight` reads the token from the `Access-Token` header, instead of
  `HTTP_ACCESS_TOKEN`: the `headers` of the request have the names of the HTTP
  headers, not those of the WSGI variables. **A `header` written in the `config`
  has to follow**: `X-Token` instead of `HTTP_X_TOKEN`.
- A README and a changelog.

### Fixes

- **Security: `Preflight` checks the signature and the expiration of the token.**
  It used to trust any token, even written by the client. A token that is forged,
  expired or unreadable gives no user. `KeycloakSource.decode_token` checks too,
  and raises, unless it gets `validate=False`.
- `Challenge` returns `None` for a wrong password, instead of a `NameError`,
  whether Keycloak answers 401 or, like the recent versions, 400.
- `Search.count` uses its criterions: it used to count all the users.
- `GroupCreate` uses `parent`, the path of a group: the new one used to be created
  at the root.

## 0.4 (2026-11-12)

- The `MagicLink` action, for the `keycloak-magic-link` extension.
- `Create` raises `UserExists` if the username or the email is already taken.
- Needs authsources 0.5.
