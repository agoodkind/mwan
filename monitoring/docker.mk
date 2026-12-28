COMPOSE   := docker compose -f compose.build.yaml
RUN_GLIBC := $(COMPOSE) run --build --rm builder
RUN_NETNS := $(COMPOSE) run --build --rm test-netns
RUN_MUSL  := $(COMPOSE) run --build --rm builder-musl
