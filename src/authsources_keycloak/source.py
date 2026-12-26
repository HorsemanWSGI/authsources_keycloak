import typing as t
from jwcrypto.jwk import JWK
from keycloak import KeycloakOpenID, KeycloakAdmin, KeycloakOpenIDConnection
from authsources.source import Source, SourceAction
from authsources.identity import User, UserID


class KeycloakData(t.TypedDict, total=False):
    username: str
    email: str
    groups: t.NotRequired[list[str]]


class KeycloakUser(User):
    data: KeycloakData

    def __init__(self, id: UserID, data: KeycloakData):
        self.id = id
        self.data = data


class KeycloakSource(Source):

    admin: KeycloakAdmin
    connector: KeycloakOpenID
    config: dict
    public_key: str

    def __init__(self,
                 connection: KeycloakOpenIDConnection,
                 *,
                 title: str,
                 description: str,
                 usertype: t.Type[KeycloakUser] = KeycloakUser,
                 config: dict | None = None,
                 bindings: t.Mapping | None = None,
                 actions: t.Iterable[SourceAction] | None = None):
        self.connector = connection.keycloak_openid
        self.admin = KeycloakAdmin(connection=connection)
        self.config = config if config is not None else {}
        self.public_key = (
            "-----BEGIN PUBLIC KEY-----\n"
            + self.connector.public_key()
            + "\n-----END PUBLIC KEY-----"
        )
        super().__init__(
            title=title,
            description=description,
            bindings=bindings,
            usertype=usertype,
            actions=actions
        )

    def decode_token(self, token: str, validate: bool = True) -> dict:
        """The claims of the token, once its signature and its expiration are
        checked with the public key of the realm.

        Raises a ``JWException`` of jwcrypto, or a ``ValueError``.
        Without ``validate``, anybody can have written the token.
        """
        if not validate:
            return self.connector.decode_token(token=token, validate=False)
        return self.connector.decode_token(
            token=token, key=JWK.from_pem(self.public_key.encode()))
