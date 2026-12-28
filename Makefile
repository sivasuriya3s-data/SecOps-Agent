# Run from WSL/Linux with Docker. `make demo` resets everything, runs the real flow and prints the result.
COMPOSE = docker compose -f deploy/compose/docker-compose.yml
LAB = docker compose -f deploy/lab/docker-compose.yml

.PHONY: lab stack demo down workbench
lab:    ## real Wazuh manager + agent host
	$(LAB) up -d --build
stack:  ## platform with all real backing services and the Wazuh shipper
	WAZUH_URL=https://host.docker.internal:55000 $(COMPOSE) --profile demo --profile lab up -d --build
workbench:  ## fresh seeded Workbench demo, no Wazuh lab needed (resets data)
	$(COMPOSE) --profile demo down -v
	$(COMPOSE) --profile demo up -d --build
	@echo "open http://localhost:3001 once the seed container prints 'seeded'"
down:
	$(COMPOSE) --profile demo --profile lab down -v
	$(LAB) down -v
demo: down lab
	@echo "waiting 100 s for the agent to register"; sleep 100
	$(MAKE) stack
	@echo "waiting 90 s for the platform"; sleep 90
	cd apps/api && uv run python ../../scripts/lab_full_flow.py
