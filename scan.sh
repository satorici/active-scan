#!/usr/bin/env bash
# Run an ACTIVE scan locally through ./compose.yml, laid out as Satori runs it: these sources at
# /data/active, results under /data/output. OPENROUTER is read from the environment, never argv.
set -euo pipefail

usage() {
	cat <<'EOF'
Usage: OPENROUTER=… scan.sh --model MODEL [options] (URL | --juice)

  URL                  the target, e.g. https://example.com/
  --juice              scan a local OWASP Juice Shop instead, started and removed with the scan
  --model ID           OpenRouter model id (required)
  --engines "A B"      engines in order, from strix raptor xalgorix (default: strix)
  --minutes N          timeout per engine, in minutes (default: 360)
  --budget USD         LLM spend for the whole scan (default: 10)
  --temperature T      Strix's temperature (default: the model's own)
  --zdr                ask OpenRouter for zero data retention, for every engine
  --provider SLUG      pin every LLM call to one OpenRouter provider, no fallback (e.g. amazon-bedrock/us)
  --image IMAGE        built from ./Dockerfile when absent (default: $ACTIVE_IMAGE, else riskpoint-active)
  --out DIR            where output/ is copied (default: ./active-<timestamp>)
EOF
	exit "${1:-2}"
}

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
model="" engines="strix" minutes=360 budget=10 temperature="" zdr="" provider="" juice="" host=""
image="${ACTIVE_IMAGE:-riskpoint-active}"
out="$PWD/active-$(date +%Y%m%d-%H%M%S)"

while (($#)); do
	case "$1" in
		--juice) juice=1; shift ;;
		--model) model="$2"; shift 2 ;;
		--engines) engines="$2"; shift 2 ;;
		--minutes) minutes="$2"; shift 2 ;;
		--budget) budget="$2"; shift 2 ;;
		--temperature) temperature="$2"; shift 2 ;;
		--zdr) zdr=1; shift ;;
		--provider) provider="$2"; shift 2 ;;
		--image) image="$2"; shift 2 ;;
		--out) out="$2"; shift 2 ;;
		-h | --help) usage 0 ;;
		-*) echo "unknown option: $1" >&2; usage ;;
		*) [[ -z $host ]] || usage; host="$1"; shift ;;
	esac
done

[[ -n $juice ]] && { [[ -z $host ]] || usage; host="http://juice:3000/"; }
[[ -n $host && -n $model ]] || usage
[[ -n ${OPENROUTER:-} ]] || { echo "OPENROUTER is not set" >&2; exit 2; }
[[ $host =~ ^https?:// ]] || { echo "URL needs a scheme: $host" >&2; exit 2; }
[[ $host == */ ]] || host="$host/"
[[ ! -e $out ]] || { echo "$out already exists" >&2; exit 2; }
for engine in $engines; do
	[[ -f $here/src/$engine/run.py ]] || { echo "unknown engine: $engine" >&2; exit 2; }
done

export OPENROUTER IMAGE="$image" HOST="$host" MODEL="$model" ORDER="$engines"
export TEMPERATURE="$temperature" ENGINE_TIMEOUT_SECONDS="$((minutes * 60))" BUDGET_USD="$budget"
[[ -z $zdr ]] || export LLM_ZDR=1
[[ -z $provider ]] || export PROVIDER="$provider"
WORK="$(mktemp -d)"
export WORK
compose() { docker compose -f "$here/compose.yml" --profile juice "$@"; }

cleanup() {
	# The container's files belong to its pentester user; opened up, this user can copy and delete them.
	compose run --rm --no-deps --user 0 --entrypoint chmod scan -R a+rwX /data >/dev/null || true
	compose down --remove-orphans >/dev/null 2>&1 || true
	[[ -d $WORK/output ]] && cp -r "$WORK/output" "$out" && echo "output: $out"
	rm -rf "$WORK"
}
trap cleanup EXIT

cp -r "$here/src" "$WORK/active"
find "$WORK/active" -name __pycache__ -prune -exec rm -rf {} +
# The image runs as its own pentester user, which maps to none of ours.
chmod -R a+rwX "$WORK"

[[ -z $juice ]] || compose up -d --wait juice
compose run --rm scan
