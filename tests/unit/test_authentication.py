import json

import pytest

from rmqtt_tls_manager.security.authentication import AuthenticationService


def test_unconfigured_security_questions_are_empty(tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")

    assert service.security_questions() == []


def test_master_password_is_stored_as_scrypt_verifier(tmp_path):
    path = tmp_path / "authentication.json"
    service = AuthenticationService(path)
    password = "Correct Horse Battery Staple"
    recovery_key = service.configure(password)

    payload = json.loads(path.read_text())
    assert payload["algorithm"] == "scrypt"
    assert password not in path.read_text()
    assert service.verify(password)
    assert not service.verify("incorrect password")
    assert recovery_key.startswith("RMQTT-")
    assert recovery_key not in path.read_text()
    assert path.stat().st_mode & 0o777 == 0o600


def test_short_master_password_is_rejected(tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    with pytest.raises(ValueError, match="at least"):
        service.configure("short")


def test_symlinked_authentication_record_is_rejected(tmp_path):
    target = tmp_path / "target.json"
    target.write_text("{}")
    link = tmp_path / "authentication.json"
    link.symlink_to(target)
    service = AuthenticationService(link)
    assert not service.is_configured()
    assert not service.verify("anything")


def test_recovery_key_resets_password_without_changing_vault_key(tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    recovery_key = service.configure("Original Master Password")
    original_key = service.vault_key("Original Master Password")
    recovered_key = service.recover_with_key(
        recovery_key, "Replacement Master Password"
    )
    assert recovered_key == original_key
    assert not service.verify("Original Master Password")
    assert service.verify("Replacement Master Password")
    assert service.vault_key("Replacement Master Password") == original_key


def test_authenticated_password_change_preserves_vault_and_recovery(tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    recovery_key = service.configure("Original Master Password")
    original_vault_key = service.vault_key("Original Master Password")

    changed_key = service.change_password(
        "Original Master Password", "Replacement Master Password"
    )

    assert changed_key == original_vault_key
    assert not service.verify("Original Master Password")
    assert service.verify("Replacement Master Password")
    assert service.vault_key("Replacement Master Password") == original_vault_key
    assert (
        service.recover_with_key(recovery_key, "Recovered Master Password")
        == original_vault_key
    )


def test_password_change_rejects_wrong_current_and_same_password(tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    service.configure("Original Master Password")

    with pytest.raises(ValueError, match="incorrect"):
        service.change_password("Wrong Master Password", "Replacement Master Password")
    with pytest.raises(ValueError, match="different"):
        service.change_password(
            "Original Master Password", "Original Master Password"
        )
    assert service.verify("Original Master Password")


def test_all_five_security_answers_are_required_for_recovery(tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    service.configure("Original Master Password")
    vault_key = service.vault_key("Original Master Password")
    questions = [
        ("What was the name of your first school?", "North School"),
        ("What city were you born in?", "Kathmandu"),
        ("What was the name of your first pet?", "Tiger"),
        ("What was your childhood nickname?", "Bee"),
        ("What street did you grow up on?", "Main Street"),
    ]
    service.configure_security_questions(vault_key, questions)
    recovered = service.recover_with_answers(
        [" north school ", "KATHMANDU", "Tiger", "bee", "main   street"],
        "Replacement Master Password",
    )
    assert recovered == vault_key
    assert service.verify("Replacement Master Password")


def test_wrong_security_answer_is_rejected(tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    service.configure("Original Master Password")
    vault_key = service.vault_key("Original Master Password")
    questions = [
        ("What was the name of your first school?", "North School"),
        ("What city were you born in?", "Kathmandu"),
        ("What was the name of your first pet?", "Tiger"),
        ("What was your childhood nickname?", "Bee"),
        ("What street did you grow up on?", "Main Street"),
    ]
    service.configure_security_questions(vault_key, questions)
    with pytest.raises(ValueError, match="incorrect"):
        service.recover_with_answers(
            ["wrong", "Kathmandu", "Tiger", "Bee", "Main Street"],
            "Replacement Master Password",
        )


def test_rotating_recovery_key_invalidates_old_key(tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    old_key = service.configure("Original Master Password")
    vault_key = service.vault_key("Original Master Password")
    new_key = service.rotate_recovery_key(vault_key)
    with pytest.raises(ValueError):
        service.recover_with_key(old_key, "Replacement Master Password")
    assert service.recover_with_key(new_key, "Replacement Master Password") == vault_key
