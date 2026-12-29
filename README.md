# authsources_keycloak

A source of users for [authsources](https://github.com/HorsemanWSGI/authsources),
from a realm of Keycloak.

```
pip install authsources_keycloak
```

It needs Python 3.11 or later.

## A source

The source takes a connection of `python-keycloak`, and the actions that are
useful to the application:

```python
from keycloak import KeycloakOpenIDConnection
from authsources.protocols import Challenge, Search
from authsources_keycloak import actions
from authsources_keycloak.source import KeycloakSource

connection = KeycloakOpenIDConnection(
    server_url="https://keycloak.example.com",
    realm_name="my-realm",
    client_id="my-client",
    client_secret_key="...",
)

source = KeycloakSource(
    connection,
    title="Keycloak",
    description="The users of my realm",
    actions=(actions.Challenge, actions.Fetch, actions.Search),
)

user = source[Challenge].challenge({"username": "ana", "password": "secret"})
users = source[Search].search({"email": "example.com"}, index=0, limit=10)
```

The public key of the realm is read when the source is created: Keycloak has to
answer at that time. The client needs a service account, with the roles of
`realm-management` that its actions use, such as `view-users` or `manage-users`.

A user is a `KeycloakUser`. Its `id` is the username, not the internal id of
Keycloak, and its `data` is what Keycloak answered. Another class can be given as
`usertype`.

## The actions

They are in `authsources_keycloak.actions`. Each one answers to the protocol of the
same name, in `authsources.protocols`.

| Action | |
|------------------|---|
| `Challenge`      | logs in with `username` and `password` |
| `Preflight`      | reads the user in the token of a header |
| `Fetch`          | finds a user by username, with its groups |
| `Search`         | by `username`, `email`, or another parameter of the Keycloak API |
| `Create`         | raises `authsources.errors.UserExists` if it is already there |
| `Update`, `Delete` | `False` if there is no such user |
| `ChangePassword` | the new password is temporary: Keycloak asks for another one |
| `MagicLink`      | needs the `keycloak-magic-link` extension on the server |
| `Groups`, `GroupCreate`, `GroupDelete`, `GroupManage` | a group is given by its path |

`Create`, `Update` and `GroupCreate` have a `check`, that a form can call before
the action: it raises `authsources.errors.Refused` if the username, the email or the
name of the group is already taken. If the realm allows duplicate emails, the client
needs the `view-realm` role for `check` to know it. Without it, they are refused.

`Preflight` reads the `Access-Token` header. The `config` of the source can name
another one: `KeycloakSource(..., config={"header": "X-Token"})`. The token has to be
signed by the realm of the source, with its active RS256 key, and not to be expired.
Otherwise there is no user:

- What sends the header has to renew the token: an access token of Keycloak lasts
  five minutes by default.
- The clocks of the servers have to agree, to a minute.
- When the keys of the realm change, the application has to be restarted.

The audience isn't checked: a token that the realm made for another client is
accepted.

An action of the application inherits from `SourceAction` and from its protocol, or
from one of these. It uses `self.source.admin`, the `KeycloakAdmin` of
`python-keycloak`, and `self.source.connector`, its `KeycloakOpenID`:

```python
class MyMagicLink(actions.MagicLink):
    ttl = 3600
```

## Tests

`pytest tests/test_offline.py` needs no server. The others need the Keycloak of
`tests/start.sh`, with Docker.
