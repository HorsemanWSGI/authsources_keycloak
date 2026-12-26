"""Actions against a faked admin client: no Keycloak server needed."""
import json
import time
from types import SimpleNamespace as NS

import pytest
from jwcrypto import jwk, jwt
from authsources import protocols
from authsources.errors import MagicLinkError, UserExists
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
    source = Source(
        title="", description="", usertype=KeycloakUser, actions=(action,))
    assert list(source) == [protocol]
    # No method of the protocol is missing, or this would be a TypeError.
    assert isinstance(source.bind(request=None)[protocol], action)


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
