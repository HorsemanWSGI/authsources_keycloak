import pytest
from types import SimpleNamespace
from authsources_keycloak.source import KeycloakSource, KeycloakUser
from authsources_keycloak import actions as keycloak_actions
from authsources.protocols import Create, Getter, Delete, Groups
from authsources.protocols import GroupCreate, GroupDelete, GroupManage
from authsources.protocols import Challenge, Preflight, Search, Update
from authsources.errors import Refused
from keycloak.keycloak_admin import KeycloakAdmin
from authsources.json import ValidationErrors


def test_source(connection):
    source = KeycloakSource(
        connection,
        title="Keycloak",
        description="Test Keycloak Source"
    )
    assert isinstance(source.admin, KeycloakAdmin)
    assert source.bindings == {}
    assert source.config == {}
    assert source.public_key.startswith("-----BEGIN PUBLIC KEY-----\n")

    bound = source.bind(request="Whatever")
    assert bound.bindings == {"request": "Whatever"}
    assert bound.config is source.config
    assert bound.public_key is source.public_key


def test_source_create_delete(connection):
    source = KeycloakSource(
        connection,
        title="Keycloak",
        description="Test Keycloak Source",
        actions=(
            keycloak_actions.Create,
            keycloak_actions.Fetch,
            keycloak_actions.Delete,
        )
    )

    # Create
    assert Create in source

    action = source[Create]
    assert action is not None
    with pytest.raises(ValidationErrors) as exc:
        action.create({})

    result = action.create({
        "username": "test",
        "password": "test",
        "email": "tester@test.com"
    })
    assert result is True

    # Fetch
    assert Getter in source

    action = source[Getter]
    assert action is not None
    user = action.get("test")
    assert isinstance(user, KeycloakUser)

    # Delete
    assert Delete in source
    action = source[Delete]
    assert action is not None
    result = action.delete('test')
    assert result is True


def test_source_group_list(connection):
    source = KeycloakSource(
        connection,
        title="Keycloak",
        description="Test Keycloak Source",
        actions=(
            keycloak_actions.Groups,
        )
    )

    assert Groups in source

    action = source[Groups]
    #assert action is not None
    groups = action.list_groups()
    assert len(groups) == 1
    assert groups[0]['name'] == 'test_group'


def test_source_group_create_delete(connection):
    source = KeycloakSource(
        connection,
        title="Keycloak",
        description="Test Keycloak Source",
        actions=(
            keycloak_actions.GroupCreate,
            keycloak_actions.GroupDelete,
            keycloak_actions.Groups,
        )
    )

    # Create
    assert GroupCreate in source

    action = source[GroupCreate]
    assert action is not None
    with pytest.raises(ValidationErrors) as exc:
        action.create_group({})

    result = action.create_group({
        "name": "mygroup",
    })
    assert result is True

    # Fetch
    assert Groups in source

    action = source[Groups]
    #assert action is not None
    groups = action.list_groups()
    assert len(groups) == 2

    # Delete
    assert GroupDelete in source
    action = source[GroupDelete]
    assert action is not None
    result = action.delete_group('mygroup')
    assert result is True


def test_login_search_and_token(connection):
    source = KeycloakSource(
        connection,
        title="Keycloak",
        description="Test Keycloak Source",
        actions=(
            keycloak_actions.Create,
            keycloak_actions.Delete,
            keycloak_actions.Challenge,
            keycloak_actions.Search,
            keycloak_actions.Preflight,
        )
    )
    names = ("first", "second")
    try:
        for name in names:
            source[Create].create({
                "username": name, "password": "test", "enabled": True,
                "email": f"{name}@test.com",
                "firstName": name, "lastName": name})

        login = source[Challenge]
        assert login.challenge(
            {"username": "first", "password": "test"}).id == "first"
        assert login.challenge(
            {"username": "first", "password": "wrong"}) is None

        search = source[Search]
        assert [u.id for u in search.search({"username": "first"})] == [
            "first"]
        assert search.count({"username": "first"}) == 1
        assert search.count({}) >= 2

        token = source.connector.token("first", "test")["access_token"]
        request = SimpleNamespace(headers={"Access-Token": token})
        assert source[Preflight].preflight(request).id == "first"
    finally:
        for name in names:
            source[Delete].delete(name)


def test_source_subgroup(connection):
    source = KeycloakSource(
        connection,
        title="Keycloak",
        description="Test Keycloak Source",
        actions=(
            keycloak_actions.GroupCreate,
            keycloak_actions.GroupDelete,
        )
    )
    source[GroupCreate].create_group({"name": "sub"}, parent="/test_group")
    path = "/test_group/sub"
    assert source.admin.get_group_by_path(path)["path"] == path
    source[GroupDelete].delete_group(path)


def refused(check, *args, **kwargs):
    with pytest.raises(Refused) as exc:
        check(*args, **kwargs)
    return list(exc.value.errors)


def test_check_users(connection):
    source = KeycloakSource(
        connection,
        title="Keycloak",
        description="Test Keycloak Source",
        actions=(
            keycloak_actions.Create,
            keycloak_actions.Update,
            keycloak_actions.Delete,
        )
    )

    def user(name, email):
        return {"username": name, "email": email, "password": "test"}

    create, update = source[Create], source[Update]
    try:
        for name in ("ana", "bob"):
            create.check(user(name, f"{name}@test.com"))
            create.create(user(name, f"{name}@test.com"))

        assert refused(create.check, user("Ana", "new@test.com")) == [
            "username"]
        assert refused(create.check, user("new", "Ana@test.com")) == ["email"]
        # Only a part of the name or of the email.
        create.check(user("an", "na@test.com"))

        update.check("ana", {"email": "ana@test.com"})
        update.check("ana", {"email": "new@test.com"})
        assert refused(
            update.check, "ana", {"email": "bob@test.com"}) == ["email"]
    finally:
        for name in ("ana", "bob"):
            source[Delete].delete(name)


def test_check_groups(connection):
    source = KeycloakSource(
        connection,
        title="Keycloak",
        description="Test Keycloak Source",
        actions=(
            keycloak_actions.GroupCreate,
            keycloak_actions.GroupDelete,
        )
    )
    action = source[GroupCreate]
    parent = "/test_group"
    assert refused(action.check, {"name": "test_group"}) == ["name"]
    action.check({"name": "test_group"}, parent=parent)
    action.check({"name": "sub"}, parent=parent)
    action.create_group({"name": "sub"}, parent=parent)
    try:
        assert refused(action.check, {"name": "sub"}, parent=parent) == [
            "name"]
        action.check({"name": "sub"})
    finally:
        source[GroupDelete].delete_group("/test_group/sub")
