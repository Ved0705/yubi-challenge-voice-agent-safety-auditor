IMAGE ?= yubi-voice-auditor
PYTHON ?= python3

.PHONY: run test bench sample verify local clean

## One command: build the pinned image (runs all tests) and audit a full day of 100k calls.
run:
	docker build -t $(IMAGE) .
	docker run --name yubi-run $(IMAGE) || (docker container rm yubi-run >/dev/null; exit 1)
	mkdir -p out
	docker cp yubi-run:/app/out/summary.json out/summary.json
	docker cp yubi-run:/app/out/report.html out/report.html
	docker container rm yubi-run >/dev/null

## Same pipeline without Docker (Python >= 3.8, standard library only).
local: test bench

test:
	$(PYTHON) -m unittest discover -s tests -t . -v

bench:
	$(PYTHON) -m src.cli run

sample:
	$(PYTHON) -m src.cli audit data/sample_calls.jsonl --workers 2 --benchmark-key

verify:
	$(PYTHON) -m src.cli verify out/audit/manifest.json

clean:
	rm -rf out
