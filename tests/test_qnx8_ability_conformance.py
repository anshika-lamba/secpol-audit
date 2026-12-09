from pathlib import Path

from secpol_audit.parser_secpol import parse_secpol_file


def test_qnx8_privilege_ability_probe_is_in_live_compiler_corpus() -> None:
    fixture = Path(__file__).parent / "fixtures" / "qnx8" / "qnx8_privilege_ability_probe.secpol"
    oracle_fixture = (
        Path(__file__).parents[1]
        / "qnx_demo"
        / "mutants"
        / "qnx8_privilege_ability_probe.secpol"
    )
    assert oracle_fixture.read_bytes() == fixture.read_bytes()
    ir = parse_secpol_file(fixture)
    abilities = {spec.name for rule in ir.ability_rules for spec in rule.abilities}
    assert {"default_priv", "xprocess_able", "spawn_setuid", "spawn_setgid"} <= abilities
