"""Actions against a faked admin client: no Keycloak server needed."""
import json
import time
from types import SimpleNamespace as NS

import pytest
from jwcrypto import jwk, jwt
from authsources import protocols
from authsources.errors import MagicLinkError, Refused, UserExists
from authsources.source import Source
from keycloak import KeycloakOpenID
from keycloak.exceptions import KeycloakAuthenticationError, KeycloakPostError

from authsources_keycloak import actions
from authsources_keycloak.source import KeycloakSource, KeycloakUser


def bound(action, admin):
    return action(NS(admin=admin))


def response(status, body=None, text=""):
    def as_json():
        if body is None:
            raise ValueError("no json")
        return body
    return NS(status_code=status, json=as_json, text=text)


def connection(answer, posted):
    def raw_post(path, data):
        posted.update(path=path, json=json.loads(data))
        return answer
    return NS(realm_name="realm", client_id="portal", raw_post=raw_post)


def test_magic_link_uses_the_connection_client():
    posted = {}
    admin = NS(connection=connection(
        response(200, {"link": "https://kc/link"}), posted))

    link = bound(actions.MagicLink, admin).create_magic_link(
        "a@x.de", "https://app/x", ttl=60)

    assert link == "https://kc/link"
    assert posted["path"] == "realms/realm/magic-link"
    assert posted["json"] == {
        "email": "a@x.de",
        "client_id": "portal",
        "redirect_uri": "https://app/x",
        "expiration_seconds": 60,
        "force_create": False,
        "send_email": False,
    }


def test_magic_link_default_ttl():
    posted = {}
    admin = NS(connection=connection(response(200, {"link": "l"}), posted))
    bound(actions.MagicLink, admin).create_magic_link("a@x.de", "https://x")
    assert posted["json"]["expiration_seconds"] == actions.MagicLink.ttl


@pytest.mark.parametrize("answer, detail", [
    (response(404, text="HTTP 404 Not Found"), "HTTP 404 Not Found"),
    (response(404, {"error": "User not found"}), "User not found"),
    (response(502, text="Bad Gateway"), "Bad Gateway"),
])
def test_magic_link_error(answer, detail):
    admin = NS(connection=connection(answer, {}))
    with pytest.raises(MagicLinkError) as exc:
        bound(actions.MagicLink, admin).create_magic_link("a@x.de", "https://x")
    assert exc.value.detail == detail
    assert exc.value.status == answer.status_code


def user():
    return {"username": "a", "password": "secret", "email": "a@x.de"}


def refusing(code, body):
    def create_user(data, exist_ok):
        raise KeycloakPostError(
            error_message=body, response_code=code, response_body=body)
    return NS(create_user=create_user)


@pytest.mark.parametrize("body, field", [
    (b'{"errorMessage":"User exists with same email"}', "email"),
    (b'{"errorMessage":"User exists with same username"}', "username"),
])
def test_create_conflict_is_a_neutral_error(body, field):
    with pytest.raises(UserExists) as exc:
        bound(actions.Create, refusing(409, body)).create(user())
    assert exc.value.field == field


def test_create_other_errors_pass_through():
    with pytest.raises(KeycloakPostError):
        bound(actions.Create, refusing(500, b"boom")).create(user())


def test_create_passes_extra_properties():
    created = []
    admin = NS(create_user=lambda data, exist_ok: created.append(data))
    assert bound(actions.Create, admin).create(
        {**user(), "groups": ["temporary"], "attributes": {"k": ["v"]}})
    assert created == [{
        "username": "a", "email": "a@x.de",
        "credentials": [{"value": "secret", "type": "password"}],
        "groups": ["temporary"], "attributes": {"k": ["v"]},
    }]


def directory(duplicates=None):
    """An admin client with a user `ana`, as Keycloak answers."""
    ana = {"id": "1", "username": "ana", "email": "ana@x.de"}
    realm = {} if duplicates is None else {
        "duplicateEmailsAllowed": duplicates}
    return NS(
        connection=NS(realm_name="realm"),
        get_realm=lambda name: realm,
        get_user_id=lambda name: "1" if name.lower() == "ana" else None,
        get_users=lambda query: (
            [ana] if query["email"].lower() == ana["email"] else []))


@pytest.mark.parametrize("username, email, fields", [
    ("bob", "bob@x.de", []),
    ("Ana", "bob@x.de", ["username"]),
    ("bob", "Ana@x.de", ["email"]),
    ("ana", "ana@x.de", ["username", "email"]),
])
def test_create_check(username, email, fields):
    data = {"username": username, "email": email, "password": "secret"}
    check = bound(actions.Create, directory()).check
    if not fields:
        assert check(data) is None
    else:
        with pytest.raises(Refused) as exc:
            check(data)
        assert list(exc.value.errors) == fields
    assert data["password"] == "secret"


@pytest.mark.parametrize("uid", ["ana", "Ana"])
def test_update_check_accepts_the_same_email(uid):
    bound(actions.Update, directory()).check(uid, {"email": "ana@x.de"})


def test_update_check_refuses_the_email_of_another():
    check = bound(actions.Update, directory()).check
    check("bob", {"email": "bob@x.de"})
    with pytest.raises(Refused) as exc:
        check("bob", {"email": "ana@x.de"})
    assert list(exc.value.errors) == ["email"]


def test_check_when_the_realm_allows_duplicate_emails():
    data = {"username": "bob", "email": "ana@x.de"}
    bound(actions.Create, directory(True)).check(data)
    bound(actions.Update, directory(True)).check("bob", data)
    with pytest.raises(Refused):
        bound(actions.Create, directory(False)).check(data)


@pytest.mark.parametrize("config, name", [
    ({}, "Access-Token"),
    ({"header": "X-Token"}, "X-Token"),
])
def test_preflight_reads_the_header_by_its_name(config, name):
    source = NS(
        config=config,
        decode_token=lambda token: {"preferred_username": token},
        usertype=lambda uid, data: (uid, data))
    preflight = actions.Preflight(source).preflight

    assert preflight(NS(headers={name: "john"})) == (
        "john", {"preferred_username": "john"})
    assert preflight(NS(headers={"Other": "john"})) is None


@pytest.mark.parametrize("action, protocol", [
    (actions.Fetch, protocols.Fetch),
    (actions.Preflight, protocols.Preflight),
    (actions.Search, protocols.Search),
    (actions.Challenge, protocols.Challenge),
    (actions.Create, protocols.Create),
    (actions.Update, protocols.Update),
    (actions.Delete, protocols.Delete),
    (actions.Groups, protocols.Groups),
    (actions.GroupCreate, protocols.GroupCreate),
    (actions.GroupDelete, protocols.GroupDelete),
    (actions.GroupManage, protocols.GroupManage),
    (actions.ChangePassword, protocols.ChangePassword),
    (actions.MagicLink, protocols.MagicLink),
])
def test_action_answers_to_its_protocol(action, protocol):
    source = object.__new__(KeycloakSource)
    Source.__init__(
        source, title="", description="", usertype=KeycloakUser,
        actions=(action,))
    assert list(source) == [protocol]
    # No method of the protocol is missing, or this would be a TypeError.
    assert isinstance(source.bind(request=None)[protocol], action)


def test_actions_need_a_keycloak_source():
    with pytest.raises(TypeError, match="Create is for KeycloakSource"):
        Source(
            title="", description="", usertype=KeycloakUser,
            actions=(actions.Create,))


REALM_KEY = jwk.JWK.generate(kty="RSA", size=2048)
OTHER_KEY = jwk.JWK.generate(kty="RSA", size=2048)


def token(key=REALM_KEY, lasts=300, alg="RS256"):
    made = jwt.JWT(header={"alg": alg}, claims={
        "preferred_username": "admin", "exp": int(time.time()) + lasts})
    made.make_signed_token(key)
    return made.serialize()


def unsigned():
    header = "eyJhbGciOiJub25lIn0"  # {"alg":"none"}
    return f"{header}.{token().split('.')[1]}."


@pytest.fixture
def realm():
    """A source with the key of its realm, but without a server."""
    source = object.__new__(KeycloakSource)
    Source.__init__(
        source, title="", description="", usertype=KeycloakUser,
        actions=(actions.Preflight, actions.Challenge))
    source.config = {}
    source.public_key = REALM_KEY.export_to_pem().decode()
    source.connector = KeycloakOpenID(
        server_url="http://localhost", realm_name="realm", client_id="app")
    return source


def test_preflight_accepts_a_token_of_the_realm(realm):
    request = NS(headers={"Access-Token": token()})
    assert realm[protocols.Preflight].preflight(request).id == "admin"


@pytest.mark.parametrize("refused", [
    token(OTHER_KEY),
    token(lasts=-300),
    token(jwk.JWK.generate(kty="oct", size=256), alg="HS256"),
    unsigned(),
    token()[:-20],
    "garbage",
    "a.b.c",
])
def test_preflight_refuses_the_other_tokens(realm, refused):
    request = NS(headers={"Access-Token": refused})
    assert realm[protocols.Preflight].preflight(request) is None


def refusing_login(error):
    def refuse(*args, **kwargs):
        raise error
    return NS(token=refuse)


@pytest.mark.parametrize("error", [
    KeycloakAuthenticationError("Invalid credentials", 401),
    KeycloakPostError("", 400, b'{"error":"invalid_grant"}'),
])
def test_challenge_wrong_password(realm, error):
    realm.connector = refusing_login(error)
    assert realm[protocols.Challenge].challenge(
        {"username": "a", "password": "b"}) is None


@pytest.mark.parametrize("error", [
    KeycloakPostError("", 400, b'{"error":"invalid_scope"}'),
    KeycloakPostError("", 500, None),
])
def test_challenge_other_errors_pass_through(realm, error):
    realm.connector = refusing_login(error)
    with pytest.raises(KeycloakPostError):
        realm[protocols.Challenge].challenge(
            {"username": "a", "password": "b"})


def test_count_uses_the_criterions():
    counted = []
    admin = NS(users_count=lambda query: counted.append(query) or 1)
    assert bound(actions.Search, admin).count({"username": "a"}) == 1
    assert counted == [{"username": "a"}]


@pytest.mark.parametrize("parent, expected", [(None, None), ("/staff", "42")])
def test_create_group_in_its_parent(parent, expected):
    created = []
    admin = NS(
        get_group_by_path=lambda path: {"/staff": {"id": "42"}}[path],
        create_group=lambda data, parent: created.append((data, parent)))
    assert bound(actions.GroupCreate, admin).create_group(
        {"name": "new"}, parent=parent)
    assert created == [({"name": "new"}, expected)]
