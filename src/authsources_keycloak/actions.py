import json
import typing as t
from authsources import source, protocols
from authsources.errors import MagicLinkError, UserExists
from authsources.json import JSONSchema
from jwcrypto.common import JWException
from keycloak.exceptions import KeycloakAuthenticationError, KeycloakPostError
from authsources_keycloak.source import KeycloakUser


class Fetch(source.SourceAction, protocols.Fetch):

    schema = None

    def get(self, uid: str) -> KeycloakUser | None:
        if kuid := self.source.admin.get_user_id(uid):
            data = self.source.admin.get_user(kuid)
            groups = self.source.admin.get_user_groups(kuid)
            data['groups'] = groups
            user = self.source.usertype(uid, data=data)
            return user


class Preflight(source.SourceAction, protocols.Preflight):

    schema = None

    def preflight(self, request: protocols.RequestProtocol):
        name = self.source.config.get("header", "Access-Token")
        if token := request.headers.get(name):
            try:
                token_info = self.source.decode_token(token=token)
            except (JWException, ValueError):
                # Forged, expired, or not a token.
                return None
            user = self.source.usertype(
                token_info['preferred_username'],
                data=token_info
            )
            return user


class Search(source.SourceAction, protocols.Search):

    schema = JSONSchema({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "User search",
        "type": "object",
        "properties": {
            "email": {
                "type": "string",
                "description": "User email."
            },
            "username": {
                "type": "string",
                "description": "User username."
            },
        }
    })

    def count(self, criterions: dict) -> int:
        return self.source.admin.users_count(criterions)

    def search(self, criterions: dict, index: int = 0, limit: int = 10):
        results = self.source.admin.get_users(
            query={"max": limit, "first": index, **criterions}
        )
        for user in results:
            yield self.source.usertype(user['username'], data=user)


class Challenge(source.SourceAction, protocols.Challenge):

    schema = JSONSchema({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Login",
        "type": "object",
        "properties": {
            "username": {
                "type": "string",
                "description": "User name."
            },
            "password": {
                "type": "string",
                "description": "User password"
            }
        },
        "required": ["username", "password"]
    })

    def challenge(self, credentials: dict) -> KeycloakUser | None:
        self.schema.validate(credentials)
        try:
            token = self.source.connector.token(
                credentials["username"],
                password=credentials["password"],
                scope="openid",
            )
        except KeycloakAuthenticationError:
            return None
        except KeycloakPostError as exc:
            # Recent versions of Keycloak refuse a login with a 400, not a 401.
            if (exc.response_code == 400
                    and b"invalid_grant" in (exc.response_body or b"")):
                return None
            raise

        # It comes from Keycloak itself, not from the request.
        token_info = self.source.decode_token(
            token["access_token"], validate=False)
        user = self.source.usertype(
            credentials["username"],
            token_info,
        )
        return user


class Create(source.SourceAction, protocols.Create):

    schema = JSONSchema({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "User",
        "type": "object",
        "properties": {
            "username": {
                "type": "string",
                "description": "User name."
            },
            "email": {
                "type": "string",
                "description": "User email."
            },
            "password": {
                "type": "string",
                "description": "User password"
            }
        },
        "required": ["username", "password", "email"],
    })

    def create(self, data: dict) -> bool:
        self.schema.validate(data)
        pwd = data.pop("password")
        data["credentials"] = [{"value": pwd, "type": "password"}]
        try:
            self.source.admin.create_user(data, exist_ok=False)
        except KeycloakPostError as exc:
            # 409 "User exists with same username/email".
            if exc.response_code == 409:
                body = exc.response_body or b""
                if isinstance(body, bytes):
                    body = body.decode("utf-8", "replace")
                field = "email" if "email" in body.lower() else "username"
                raise UserExists(field) from exc
            raise
        return True


class Update(source.SourceAction, protocols.Update):

    schema = JSONSchema({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "User update",
        "type": "object",
        "properties": {
            "email": {
                "type": "string",
                "description": "User email."
            }
        },
        "required": ["email"],
    })

    def update(self, uid: str, data: dict) -> bool:
        self.schema.validate(data)
        if kuid := self.source.admin.get_user_id(uid):
            self.source.admin.update_user(
                user_id=kuid,
                payload=data
            )
            return True
        return False


class Delete(source.SourceAction, protocols.Delete):

    schema = None

    def delete(self, uid: str) -> bool:
        if kuid := self.source.admin.get_user_id(uid):
            self.source.admin.delete_user(user_id=kuid)
            return True
        return False


class Groups(source.SourceAction, protocols.Groups):

    schema = None

    def list_groups(self):
        groups = self.source.admin.get_groups()
        return groups

    def list_user_groups(self, userid: str):
        kuid = self.source.admin.get_user_id(userid)
        return self.source.admin.get_user_groups(user_id=kuid)


class GroupCreate(source.SourceAction, protocols.GroupCreate):

    schema = JSONSchema({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "GroupRepresentation",
        "type": "object",
        "properties": {
            "id" : {
                "type" : "string"
            },
            "name" : {
                "type" : "string"
            },
            "path" : {
                "type" : "string"
            }
        },
        "required": ["name"],
    })

    def create_group(self, data: dict, *, parent: str | None = None) -> bool:
        self.schema.validate(data)
        if parent is not None:
            parent = self.source.admin.get_group_by_path(parent)["id"]
        self.source.admin.create_group(data, parent=parent)
        return True


class GroupDelete(source.SourceAction, protocols.GroupDelete):

    def delete_group(self, groupid: str) -> bool:
        group = self.source.admin.get_group_by_path(groupid)
        self.source.admin.delete_group(group['id'])
        return True


class GroupManage(source.SourceAction, protocols.GroupManage):

    schema = None

    def list_group_users(self, groupid: str):
        group = self.source.admin.get_group_by_path(groupid)
        group_members = self.source.admin.get_group_members(group["id"])
        for data in group_members:
            yield self.source.usertype(
                id=data["username"],
                data=data,
            )

    def add_group_user(self, groupid: str, userid: str) -> bool:
        kuid = self.source.admin.get_user_id(userid)
        group = self.source.admin.get_group_by_path(groupid)
        self.source.admin.group_user_add(kuid, group["id"])
        return True

    def remove_group_user(self, groupid: str, userid: str):
        kuid = self.source.admin.get_user_id(userid)
        group = self.source.admin.get_group_by_path(groupid)
        self.source.admin.group_user_remove(kuid, group["id"])
        return True


class ChangePassword(source.SourceAction, protocols.ChangePassword):

    schema = None

    def change_password(self, uid: t.Any, new_value: str):
        if kuid := self.source.admin.get_user_id(uid):
            self.source.admin.set_user_password(
                user_id=kuid,
                password=new_value,
                temporary=True
            )
            return True
        return False


class MagicLink(source.SourceAction, protocols.MagicLink):
    """Magic links through the ``keycloak-magic-link`` extension, that
    needs to be deployed on the Keycloak server.

    The link logs into the client of the source's connection.
    """

    schema = None
    ttl: int = 604800  # seconds, used when the caller gives none.

    def create_magic_link(
            self, email: str, redirect_uri: str, *,
            ttl: int | None = None) -> str:
        conn = self.source.admin.connection
        payload = {
            "email": email,
            "client_id": conn.client_id,
            "redirect_uri": redirect_uri,
            "expiration_seconds": self.ttl if ttl is None else ttl,
            "force_create": False,  # The user must exist.
            "send_email": False,    # The caller delivers the link.
        }
        # Through the admin connection: it fetches the token on first use
        # and refreshes an expired one.
        response = conn.raw_post(
            f"realms/{conn.realm_name}/magic-link", data=json.dumps(payload))
        if response.status_code != 200:
            raise self.error(response)
        return response.json()["link"]

    @staticmethod
    def error(response) -> MagicLinkError:
        try:
            message = response.json().get("error") or response.text
        except (ValueError, AttributeError):
            message = response.text
        return MagicLinkError(message, response.status_code)
