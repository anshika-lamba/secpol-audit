from pathlib import Path

from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.paths import is_privileged_ability


def test_qnx_documented_policy_example_parses_postfix_modifiers_and_negative_abilities():
    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "external"
        / "qnx8_secpol_utility_example.secpol"
    )

    policy = parse_secpol_file(fixture)
    specs = [spec for rule in policy.ability_rules for spec in rule.abilities]

    iosock_rule = next(rule for rule in policy.ability_rules if rule.sources == ("iosock_t",))
    assert {spec.name for spec in iosock_rule.abilities} == {
        "able_create", "mem_phys", "priority", "interrupt", "iofunc/dup"
    }
    assert all("nonroot" in spec.modifiers for spec in iosock_rule.abilities)

    fork = next(spec for spec in specs if spec.name == "fork")
    assert fork.modifiers == ("unlock", "noinherit")
    assert fork.excluded is False

    negative_mem_phys = next(spec for spec in specs if spec.name == "mem_phys" and spec.excluded)
    assert negative_mem_phys.excluded is True
    assert negative_mem_phys.canonical() == "-mem_phys"
    assert is_privileged_ability(negative_mem_phys) == (False, None)

    default_priv = next(spec for spec in specs if spec.name == "default_priv")
    assert default_priv.excluded is False


def test_pseudo_ability_exclusion_does_not_create_an_escalation_edge():
    from secpol_audit.parser_secpol import parse_secpol_text
    from secpol_audit.paths import analyze_paths

    policy = parse_secpol_text(
        """
        type source_t;
        type target_t;
        allow source_t self:ability { default_priv -settypeid };
        allow target_t self:ability { mem_phys:0x1000-0x2000 };
        """,
        "negative_settypeid_exclusion.secpol",
    )
    result = analyze_paths(policy)
    assert not any(
        edge.src == "source_t" and edge.dst == "target_t"
        for edge in result.escalation_edges
    )
