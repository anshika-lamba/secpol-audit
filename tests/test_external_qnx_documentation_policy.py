from pathlib import Path

from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.paths import is_privileged_ability


def test_qnx_documented_policy_example_parses_with_documented_ability_syntax():
    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "external"
        / "qnx8_secpol_utility_example.secpol"
    )
    oracle_fixture = (
        Path(__file__).parents[1]
        / "qnx_demo"
        / "mutants"
        / "qnx8_secpol_utility_example.secpol"
    )
    assert oracle_fixture.read_bytes() == fixture.read_bytes()

    ir = parse_secpol_file(fixture)

    iosock_rule = next(rule for rule in ir.ability_rules if rule.sources == ("iosock_t",))
    assert {spec.name for spec in iosock_rule.abilities} == {
        "able_create",
        "mem_phys",
        "priority",
        "interrupt",
        "iofunc/dup",
    }
    able_create = next(spec for spec in iosock_rule.abilities if spec.name == "able_create")
    assert able_create.modifiers == ("nonroot",)
    assert all(
        "nonroot" not in spec.modifiers
        for spec in iosock_rule.abilities
        if spec.name != "able_create"
    )

    sshd_rules = [rule for rule in ir.ability_rules if rule.sources == ("sshd_t",)]
    fork = next(spec for rule in sshd_rules for spec in rule.abilities if spec.name == "fork")
    spawn = next(spec for rule in sshd_rules for spec in rule.abilities if spec.name == "spawn")
    assert fork.modifiers == ("unlock", "noinherit")
    assert spawn.modifiers == ("noinherit",)

    root_rule = next(rule for rule in ir.ability_rules if rule.sources == ("root_t",))
    default_priv = next(spec for spec in root_rule.abilities if spec.name == "default_priv")
    excluded = next(spec for spec in root_rule.abilities if spec.name == "mem_phys")
    assert not default_priv.negated
    assert excluded.negated
    assert excluded.canonical() == "-mem_phys"
    assert is_privileged_ability(excluded)[0] is False
