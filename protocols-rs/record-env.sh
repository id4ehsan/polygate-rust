# Offline/deterministic recording environment for protocols-rs (source this).
# Pins module config to shipped defaults: no config/models/agent-tools/
# preamble files, no keys, agentTools on (manifest file absent -> []),
# preamble empty. No live endpoints are contacted by the ported slice.
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH" TMPDIR="$HOME/.tmp"
export CARGO_BUILD_BUILD_DIR="$HOME/workspace/.cache/cargo-build/protocols"
export ZEN_PROXY_CONFIG="$HOME/.tmp/protocols-nonexistent/zen-proxy.json"
export ZEN_PROXY_MODELS="$HOME/.tmp/protocols-nonexistent/models.json"
export ZEN_PROXY_AGENT_TOOLS="$HOME/.tmp/protocols-nonexistent/agent-tools.json"
export ZEN_PROXY_AGENT_PREAMBLE="$HOME/.tmp/protocols-nonexistent/agent-preamble.txt"
export HOST=127.0.0.1 PORT=8787 ZEN_URL=https://opencode.ai/inference/openai/v1
export ZEN_UA=opencode/latest/2.1.4/cli ZEN_CLIENT=cli ZEN_PROJECT_HASH=
export ZEN_TRACING=1 AUTO_UA=1 UA_REFRESH_MS=21600000 INJECT_SESSION=1
export PROBE_AUTH=auto DEFAULT_MODEL= MODEL_ALIASES='{}'
export FALLBACK_MODELS='["space-bunny-free","mimo-v2.6-flash-free","big-pickle","muse-spark-1.3-contributor-free","muse-spark-1.2-contributor-free","nemotron-3.5-lightning-free","longcat-2.5-preview-free","step-5-preview-free","cat-jam-free","deepseek-v4.1-flash-free","nemotron-3.5-super-vl-free"]'
export AGENT_PREAMBLE= AGENT_TOOLS=1
export RESPONSES_MODELS='["gpt-5*","gpt-6*","grok-*","muse-spark-*"]'
export MAX_BODY_BYTES=33554432 RETRIES_PER_MODEL=2 RETRY_BACKOFF_MS=500
export RATE_LIMIT_MAX=0 RATE_LIMIT_WINDOW_MS=60000 PROXY_KEY= ZEN_KEY=
export TRUST_FORWARDED=0 TIMEOUT_MS=120000 CACHE_MS=30000 AUTO_SYNC=1 AUTO_SYNC_MS=3600000
