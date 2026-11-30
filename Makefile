# Convenience targets (Linux/macOS). Windows users run the same commands shown in README.md.
PY ?= python

.PHONY: install check test data compile runs report

install:
	$(PY) -m pip install -r requirements.txt
	$(PY) -m pip install -e .

check:
	$(PY) -m protaudit.config
	$(PY) -m protaudit.meta

test:
	$(PY) -m pytest -q

data:
	$(PY) scripts/fetch_data.py
	$(PY) scripts/build_dataset.py --check

compile:
	$(PY) scripts/check_compile.py

runs:
	$(PY) scripts/run_llm.py
	$(PY) scripts/run_slither.py
	$(PY) scripts/run_mythril.py

report:
	$(PY) scripts/score.py
	$(PY) scripts/make_tables.py
	$(PY) scripts/make_figures.py
	$(PY) scripts/make_facts.py
