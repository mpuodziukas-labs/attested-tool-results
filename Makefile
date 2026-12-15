PYTHON ?= python3

.PHONY: test mutants regen check

# RESULTS_CMD prints the README results table from the repo evaluator
RESULTS_CMD ?= $(PYTHON) report.py

# the repo test commands
test:
	@$(PYTHON) -c "import pytest" 2>/dev/null || { echo "need: python3 -m pip install --require-hashes -r requirements-dev.txt"; exit 1; }
	$(PYTHON) evaluate.py
	$(PYTHON) -m pytest -q -p no:cacheprovider

# disables each check in a scratch copy; exit 0 only if every mutant is caught
mutants:
	$(PYTHON) mutants.py

# rewrite the README results table from the repo code and data
regen:
	$(PYTHON) tools/regen_table.py --cmd "$(RESULTS_CMD)"

# exit 1 if the README results table differs from what report.py prints
check:
	$(PYTHON) tools/regen_table.py --check --cmd "$(RESULTS_CMD)"

.PHONY: selftest
selftest: mutants  ## planted-bug run: every planted bug must be caught
