# Run from WSL/Linux with Docker. `make demo` resets everything, runs the real flow and prints the result.
COMPOSE = docker compose -f deploy/compose/docker-compose.yml
LAB = docker compose -f deploy/lab/docker-compose.yml

.PHONY: lab stack demo down
lab:    ## real Wazuh manager + agent host
	$(LAB) up -d --build
stack:  ## platform with all real backing services and the Wazuh shipper
	$(COMPOSE) --profile demo --profile lab up -d --build
down:
	$(COMPOSE) --profile demo --profile lab down -v
	$(LAB) down -v
demo: down lab
	@echo "waiting 100 s for the agent to register"; sleep 100
	$(MAKE) stack
	@echo "waiting 90 s for the platform"; sleep 90
	cd apps/api && uv run python ../../scripts/lab_full_flow.py
