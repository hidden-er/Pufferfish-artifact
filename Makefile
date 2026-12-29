PYTHON ?= python3
RUN_ID := $(shell date -u +%Y%m%dT%H%M%SZ)
RUN_DIR := out/full-$(RUN_ID)
DRIVER = benchmark/comparison/load/causal
BLOCKEMULATOR_DIR ?= data/block-emulator
export BLOCKEMULATOR_DIR
export PYTHONDONTWRITEBYTECODE := 1
export GOWORK := off

.PHONY: build test reproduce fetch smoke full clean

build:
	mkdir -p out
	cd benchmark && go build -o ../out/pufferfish .

test:
	cd benchmark && go test ./...

reproduce:
	$(PYTHON) analysis/summarize.py
	$(PYTHON) analysis/plots.py

fetch:
	$(PYTHON) scripts/fetch_data.py

smoke: fetch
	$(PYTHON) $(DRIVER)/scale_run.py "$(BLOCKEMULATOR_DIR)" out/smoke/raw --smoke
	$(PYTHON) analysis/smoke.py out/smoke/raw "$(BLOCKEMULATOR_DIR)/selectedTxs_300K.csv" out/smoke/summary

full:
	@test "$$(uname -s)" = Linux || { echo 'The full experiment requires Linux with GNU tools.'; exit 1; }
	test ! -e "$(RUN_DIR)"
	$(PYTHON) scripts/fetch_data.py
	bash $(DRIVER)/reproduce.sh "$(BLOCKEMULATOR_DIR)" "$(RUN_DIR)/results" "$(RUN_ID)"
	$(PYTHON) analysis/summarize.py "$(RUN_DIR)/results/formal-$(RUN_ID)" "$(RUN_DIR)"
	$(PYTHON) analysis/plots.py --results "$(RUN_DIR)"

clean:
	rm -rf out
