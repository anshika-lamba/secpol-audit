from pathlib import Path

import pytest

from secpol_audit.ir import ParseDiagnostic
from secpol_audit.parser_secpol import parse_secpol_file


def test_qnx_documented_policy_example_fails_closed_on_postfix_ability_modifiers():
    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "external"
        / "qnx8_secpol_utility_example.secpol"
    )

    with pytest.raises(ParseDiagnostic) as exc_info:
        parse_secpol_file(fixture)

    diagnostic = exc_info.value
    assert diagnostic.code == "PARSE_ERROR"
    assert "Dangling ability modifier(s) 'unlock noinherit' without an ability" in diagnostic.message
    assert diagnostic.span.line == 30
