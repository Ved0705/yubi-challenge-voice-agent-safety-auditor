IMAGE ?= yubi-voice-auditor

.PHONY: run test

## One command: build the pinned image (all tests run during the build), then audit
## a full synthetic day of 100,000 calls end to end and print the results.
run:
	docker build -t $(IMAGE) .
	docker run --rm $(IMAGE)

## Tests only, without Docker (Python >= 3.8, standard library only).
test:
	python3 -m unittest discover -s tests -t .
