## Summary
Describe what changed and why.

## Type of Change
- [ ] Bug fix
- [ ] Feature or security hardening
- [ ] Documentation / repository hygiene
- [ ] Test or CI update

## Verification
List the commands you ran locally and their results (for example: `python -W default -m unittest discover -s tests -v`).

## Checklist
- [ ] Compatible with Python 3.10+ (no PEP 701 f-string backslashes or 3.11+-only stdlib APIs)
- [ ] `python -m compileall -q ai_security_gate tests` passes
- [ ] `python -W default -m unittest discover -s tests -v` passes (with new regression tests for behavior/security fixes)
- [ ] All text files are UTF-8 without BOM; no secrets, logs, personal paths, or em-dashes (`\u2014`) added
- [ ] Updated `README.md` and `SECURITY.md` if behavior, config keys, CLI flags, or test counts changed
