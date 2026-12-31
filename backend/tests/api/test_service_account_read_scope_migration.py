"""Exercise the 0161 → 0162 transition inside the test's PostgreSQL transaction."""

import hashlib
import secrets

import pytest
from django.db import connection
from django.db.migrations.loader import MigrationLoader
from django.utils import timezone

from api.models import ServiceAccountToken

TARGET = ("api", "0162_service_account_token_read_scope")


@pytest.mark.django_db
def test_legacy_duplicates_stop_migration_without_disclosing_material(caplog):
    loader = MigrationLoader(connection)
    migration = loader.get_migration(*TARGET)
    before = loader.project_state([TARGET], at_end=False)
    with connection.schema_editor() as editor:
        migration.unapply(before.clone(), editor)

    org = before.apps.get_model("api", "Organisation").objects.create(name="Upgrade")
    account = before.apps.get_model("api", "ServiceAccount").objects.create(
        organisation=org, name="legacy"
    )
    tokens = before.apps.get_model("api", "ServiceAccountToken").objects
    raw = secrets.token_hex(32)
    old = {
        "service_account": account,
        "created_by_service_account": account,
        "name": "legacy",
        "token": raw,
        "identity_key": secrets.token_hex(32),
        "wrapped_key_share": secrets.token_hex(56),
    }
    active = tokens.create(**old)
    revoked = tokens.create(**old, deleted_at=timezone.now(), offline_access=False)
    connection.check_constraints()

    with pytest.raises(RuntimeError) as refusal, connection.schema_editor() as editor:
        migration.apply(before.clone(), editor)

    message = str(refusal.value)
    private = (
        raw,
        hashlib.sha256(raw.encode("ascii")).hexdigest(),
        old["identity_key"],
        old["wrapped_key_share"],
    )
    if any(item in message or item in caplog.text for item in private):
        pytest.fail("Migration disclosed legacy material")
    assert "duplicate" in message.lower()
    assert tokens.filter(token=raw).count() == 2

    # Distinct old rows, including revoked ones, must survive the same upgrade.
    tokens.filter(pk=revoked.pk).update(token=secrets.token_hex(32))
    connection.check_constraints()
    with connection.schema_editor() as editor:
        migration.apply(before.clone(), editor)
    migrated = ServiceAccountToken.objects.filter(
        service_account_id=account.pk,
        read_digest=None,
        read_environment=None,
        read_key_digests__isnull=True,
    )
    assert migrated.filter(pk=active.pk, offline_access=True, deleted_at=None).exists()
    assert migrated.filter(
        pk=revoked.pk, offline_access=False, deleted_at__isnull=False
    ).exists()
