import io
import json
import sys

from swarmauth import CapabilityToken, Constraints, KeyPair
from swarmauth.cli import main


def test_inspection_is_unverified_and_omits_credentials_and_pinned_values(monkeypatch, capsys):
    keys = KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=keys, iss="issuer", sub="tool:x", capabilities=["tool:x"],
                                 constraints=Constraints(allowed_params={"account": "private-account"}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(token))
    assert main(["inspect"]) == 0
    result = capsys.readouterr().out
    assert json.loads(result)["verified"] is False
    assert token not in result and "private-account" not in result


def test_policy_check_fails_closed_without_signing(tmp_path, capsys):
    policy = tmp_path / "policy.json"
    request = tmp_path / "request.json"
    policy.write_text(json.dumps({"grants": [{"iss": "issuer", "sub": "tool:x", "capabilities": ["tool:read"]}]}))
    request.write_text(json.dumps({"iss": "issuer", "sub": "tool:x", "capabilities": ["tool:write"]}))
    assert main(["policy-check", "--policy-file", str(policy), "--request-file", str(request)]) == 1
    assert json.loads(capsys.readouterr().err)["code"] == "POLICY_VIOLATION"


def test_verify_checks_signature_and_pins_without_authorizing(monkeypatch, tmp_path, capsys):
    keys = KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=keys, iss="issuer", sub="tool:x", capabilities=["tool:x"],
                                 constraints=Constraints(allowed_params={"account": "acct_1"}))
    params = tmp_path / "params.json"
    params.write_text(json.dumps({"account": "acct_1"}))
    args = ["verify", "--public-key-hex", keys.public_bytes.hex(), "--audience", "tool:x",
            "--capability", "tool:x", "--params-file", str(params)]
    monkeypatch.setattr(sys, "stdin", io.StringIO(token))
    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["signature_and_pins_valid"] is True
    assert result["execution_authorized"] is False and result["usage_reserved"] is False

    params.write_text(json.dumps({"account": "acct_2"}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(token))
    assert main(args) == 1
    assert json.loads(capsys.readouterr().err)["code"] == "CONSTRAINT_VIOLATION"


def test_verify_rejects_wrong_key_and_bad_input(monkeypatch, capsys):
    keys, other = KeyPair.generate(), KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=keys, iss="issuer", sub="tool:x", capabilities=["tool:x"])
    base = ["verify", "--audience", "tool:x", "--capability", "tool:x", "--public-key-hex"]
    monkeypatch.setattr(sys, "stdin", io.StringIO(token))
    assert main(base + [other.public_bytes.hex()]) == 1
    assert json.loads(capsys.readouterr().err)["code"] == "INVALID_SIGNATURE"
    monkeypatch.setattr(sys, "stdin", io.StringIO(token))
    assert main(base + ["abcd"]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "INVALID_INPUT"


def test_inspect_refuses_oversized_input(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("a" * 70000))
    assert main(["inspect"]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "INVALID_INPUT"


def test_policy_check_allows_a_covered_request(tmp_path, capsys):
    policy = tmp_path / "policy.json"
    request = tmp_path / "request.json"
    policy.write_text(json.dumps({"grants": [{"iss": "issuer", "sub": "tool:x", "capabilities": ["tool:*"],
                                              "max_calls": 5}]}))
    request.write_text(json.dumps({"iss": "issuer", "sub": "tool:x", "capabilities": ["tool:read"],
                                   "constraints": {"max_calls": 2}}))
    assert main(["policy-check", "--policy-file", str(policy), "--request-file", str(request)]) == 0
    assert json.loads(capsys.readouterr().out) == {"decision": "allowed", "signed": False}


def test_module_entry_point_runs():
    import subprocess

    completed = subprocess.run([sys.executable, "-m", "swarmauth", "--help"], capture_output=True, text=True)
    assert completed.returncode == 0 and "inspect" in completed.stdout
