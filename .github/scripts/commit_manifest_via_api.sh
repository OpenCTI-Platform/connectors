#!/usr/bin/env bash
# Commits the regenerated manifest and config schemas back to BRANCH through
# the REST Git Data API (blobs, tree, commit, ref), so the commit is signed by
# GitHub on behalf of the App and shows as Verified.
#
# Replaces planetscale/ghcommit-action, whose single GraphQL
# createCommitOnBranch call carries every file inline: with a ~20 MB
# manifest.json the payload is ~30 MB of base64 and the API gateway answers
# 504 Gateway Timeout. Here each file is its own blob upload, and every call is
# retried, which is safe because:
# - blobs are content-addressed (an existing blob is not uploaded again);
# - an orphan tree or commit left by a failed attempt is harmless;
# - the ref update is not forced, and a 5xx that actually landed is detected
#   by finding our own commit at the branch head on the next attempt.
#
# The commit is rebuilt on the current branch head at each attempt. When the
# branch received a newer non-manifest commit meanwhile, the commit is skipped
# (see branch_has_newer_commits.sh): that commit's own run regenerates
# everything.
#
# Required environment variables:
#   GH_TOKEN (GitHub App installation token), REPO (owner/name), BRANCH,
#   EXPECTED_SHA, COMMIT_MESSAGE
# Arguments: git pathspecs of the files to commit.
set -euo pipefail

: "${GH_TOKEN:?}" "${REPO:?}" "${BRANCH:?}" "${EXPECTED_SHA:?}" "${COMMIT_MESSAGE:?}"
[[ "$#" -gt 0 ]] || { echo "::error::No pathspec given." >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAX_ATTEMPTS="${MAX_ATTEMPTS:-5}"
CALL_TIMEOUT="${CALL_TIMEOUT:-180}"

for cmd in gh jq git timeout base64; do
  command -v "$cmd" >/dev/null 2>&1 || {
    echo "::error::'${cmd}' is required (gh, jq, git, GNU coreutils)." >&2
    exit 1
  }
done
base64 -w0 </dev/null >/dev/null 2>&1 || {
  echo "::error::GNU base64 (with -w0) is required: install GNU coreutils." >&2
  exit 1
}

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

# Runs a command until it succeeds, with exponential backoff. Never use it in
# a $(...) or a redirect directly: wrap the command in `capture`, otherwise
# the output of the failed attempts is captured too.
retry() {
  local attempt=1 delay=5
  until "$@"; do
    if [[ "$attempt" -ge "$MAX_ATTEMPTS" ]]; then
      echo "::error::Giving up after ${attempt} attempts: $*" >&2
      return 1
    fi
    echo "::warning::Attempt ${attempt}/${MAX_ATTEMPTS} failed, retrying in ${delay}s: $*" >&2
    sleep "$delay"
    attempt=$((attempt + 1))
    delay=$((delay * 2))
  done
}

# Prints a command's output only when it succeeds. `gh api` writes the error
# body of a failed call (JSON, or the HTML page of a 504) to stdout.
# shellcheck disable=SC2329 # called through retry
capture() {
  local out
  out="$("$@")" || return 1
  printf '%s\n' "$out"
}

api() {
  timeout "$CALL_TIMEOUT" gh api -H "X-GitHub-Api-Version: 2022-11-28" "$@"
}

# Lists the generated files added, modified or deleted since the checked-out
# commit, untracked new schemas included. Unlike `git add`, neither command
# fails on a pathspec that matches nothing.
{
  git diff --no-renames --name-status -z HEAD -- "$@"
  git ls-files -z --others --exclude-standard -- "$@" | while IFS= read -r -d '' path; do
    printf 'A\0%s\0' "$path"
  done
} > "$WORK/changes"
if [[ ! -s "$WORK/changes" ]]; then
  echo "No generated file changed. Nothing to commit."
  exit 0
fi

# Uploads one blob unless the repository already has it.
# shellcheck disable=SC2329 # called through retry
upload_blob() {
  local path="$1" sha="$2" created
  if api "repos/${REPO}/git/blobs/${sha}" --silent 2>/dev/null; then
    return 0
  fi
  jq -n --rawfile content <(base64 -w0 -- "$path") \
    '{content: $content, encoding: "base64"}' > "$WORK/blob.json"
  created="$(api "repos/${REPO}/git/blobs" --method POST --input "$WORK/blob.json" --jq .sha)" || return 1
  [[ "$created" = "$sha" ]] || {
    echo "::error::Blob SHA mismatch for ${path}: expected ${sha}, got ${created}." >&2
    return 1
  }
}

# Tells whether PATH exists at commit REF: 0 when it does, 1 when it doesn't,
# 2 when the API call failed.
# shellcheck disable=SC2329 # called through path_exists
path_exists_once() {
  local path="$1" ref="$2" encoded
  encoded="$(jq -rn --arg p "$path" '$p | split("/") | map(@uri) | join("/")')"
  if api "repos/${REPO}/contents/${encoded}?ref=${ref}" --silent 2>"$WORK/exists.err"; then
    return 0
  fi
  grep -q "HTTP 404" "$WORK/exists.err" && return 1
  cat "$WORK/exists.err" >&2
  return 2
}

path_exists() {
  local attempt rc
  for attempt in $(seq 1 "$MAX_ATTEMPTS"); do
    rc=0
    path_exists_once "$1" "$2" || rc=$?
    [[ "$rc" -lt 2 ]] && return "$rc"
    echo "::warning::Checking ${1} failed (attempt ${attempt}/${MAX_ATTEMPTS})." >&2
    sleep $((5 * attempt))
  done
  echo "::error::Could not check whether ${1} exists at ${2}." >&2
  exit 1
}

# Uploads the added and modified files, and lists the deleted ones. A deletion
# only becomes a tree entry (sha null) when the path still exists at the head
# the commit is built on: an overlapping run may already have removed it, and
# GitHub rejects the deletion of a missing path.
: > "$WORK/upserts.ndjson"
: > "$WORK/deletes"
while IFS= read -r -d '' status && IFS= read -r -d '' path; do
  if [[ "$status" = "D" ]]; then
    printf '%s\0' "$path" >> "$WORK/deletes"
  else
    sha="$(git hash-object -- "$path")"
    retry upload_blob "$path" "$sha"
    jq -nc --arg p "$path" --arg s "$sha" '{path: $p, mode: "100644", type: "blob", sha: $s}' >> "$WORK/upserts.ndjson"
  fi
done < "$WORK/changes"
echo "Uploaded $(wc -l < "$WORK/upserts.ndjson") changed file(s), $(tr -cd '\0' < "$WORK/deletes" | wc -c) deleted."

last_commit=""
for attempt in $(seq 1 "$MAX_ATTEMPTS"); do
  head="$(retry capture api "repos/${REPO}/git/ref/heads/${BRANCH}" --jq .object.sha)"

  # A previous ref update answered with an error but went through.
  if [[ -n "$last_commit" ]] && [[ "$head" = "$last_commit" ]]; then
    echo "Branch '${BRANCH}' already points to ${last_commit}."
    exit 0
  fi

  # A failed check stops the script (set -e) rather than committing on top of
  # a head that may hold newer work.
  if [[ "$head" != "$EXPECTED_SHA" ]]; then
    newer="$(retry capture bash "${SCRIPT_DIR}/branch_has_newer_commits.sh")"
    if [[ "$newer" != "false" ]]; then
      echo "::warning::Branch '${BRANCH}' has newer commits than ${EXPECTED_SHA}. Skipping manifest commit: the run for the newer commit regenerates it."
      exit 0
    fi
  fi

  cp "$WORK/upserts.ndjson" "$WORK/entries.ndjson"
  while IFS= read -r -d '' path; do
    if path_exists "$path" "$head"; then
      jq -nc --arg p "$path" '{path: $p, mode: "100644", type: "blob", sha: null}' >> "$WORK/entries.ndjson"
    fi
  done < "$WORK/deletes"
  if [[ ! -s "$WORK/entries.ndjson" ]]; then
    echo "Branch '${BRANCH}' already has these contents. Nothing to commit."
    exit 0
  fi

  base_tree="$(retry capture api "repos/${REPO}/git/commits/${head}" --jq .tree.sha)"
  jq -s --arg base "$base_tree" '{base_tree: $base, tree: .}' "$WORK/entries.ndjson" > "$WORK/tree.json"
  tree="$(retry capture api "repos/${REPO}/git/trees" --method POST --input "$WORK/tree.json" --jq .sha)"
  if [[ "$tree" = "$base_tree" ]]; then
    echo "Branch '${BRANCH}' already has these contents. Nothing to commit."
    exit 0
  fi

  # No author, committer or signature: GitHub signs the commit as the App.
  jq -n --arg m "$COMMIT_MESSAGE" --arg t "$tree" --arg p "$head" \
    '{message: $m, tree: $t, parents: [$p]}' > "$WORK/commit.json"
  retry capture api "repos/${REPO}/git/commits" --method POST --input "$WORK/commit.json" > "$WORK/commit.out"
  last_commit="$(jq -r .sha "$WORK/commit.out")"
  if [[ "$(jq -r .verification.verified "$WORK/commit.out")" != "true" ]]; then
    echo "::error::Commit ${last_commit} is not verified ($(jq -r .verification.reason "$WORK/commit.out")). Not updating '${BRANCH}'." >&2
    exit 1
  fi

  if api "repos/${REPO}/git/refs/heads/${BRANCH}" --method PATCH \
       -f sha="$last_commit" -F force=false --silent; then
    echo "Committed ${last_commit} to '${BRANCH}'."
    exit 0
  fi
  echo "::warning::Updating '${BRANCH}' failed (attempt ${attempt}/${MAX_ATTEMPTS}), rebuilding on the current head." >&2
  sleep $((5 * attempt))
done

# The last update may still have landed.
head="$(retry capture api "repos/${REPO}/git/ref/heads/${BRANCH}" --jq .object.sha)"
if [[ "$head" = "$last_commit" ]]; then
  echo "Branch '${BRANCH}' already points to ${last_commit}."
  exit 0
fi
echo "::error::Could not update '${BRANCH}' after ${MAX_ATTEMPTS} attempts." >&2
exit 1
