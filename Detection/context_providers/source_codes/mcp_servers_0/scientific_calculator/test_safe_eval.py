import pytest

from scientific_calculator import safe_eval_expression


@pytest.mark.parametrize("expr,expected", [("2 + 3 * 4", 14), ("sum([1, 2, 3])", 6), ("factorial(5)", 120), ("2**10", 1024)])
def test_valid(expr, expected):
    assert safe_eval_expression(expr) == expected


@pytest.mark.parametrize("payload", [
    '[c for c in (1).__class__.__base__.__subclasses__() if c.__name__=="catch_warnings"][0]()._module.__builtins__["__import__"]("os").popen("whoami").read()',
    "__import__('os').system('id')", "(1).__class__", "open('x')", "lambda: 1", "9**9**9**9", "factorial(10**6)",
])
def test_rejected(payload):
    with pytest.raises((ValueError, SyntaxError)):
        safe_eval_expression(payload)
