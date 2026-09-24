# Convenience targets (Linux/macOS). Windows users run the same commands shown in README.md.
PY ?= python

.PHONY: install check test

install:
	$(PY) -m pip install -r requirements.txt
	$(PY) -m pip install -e .

check:
	$(PY) -m protaudit.config
	$(PY) -m protaudit.meta

test:
	$(PY) -m pytest -q
