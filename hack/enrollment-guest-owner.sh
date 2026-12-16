# Sourced by the disposable two-host harness. Never import a run ID from its caller.
enrollment_run=
enrollment_qualified=

end_two_host_run() {
  local rc=$1
  trap - EXIT
  trap '' INT TERM HUP
  cleanup_enrollment || rc=1
  cleanup "$rc"
}

own_two_host_exit() {
  trap 'end_two_host_run "$?"' EXIT
  trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
}

enrollment_case() {
  local case=$1 output
  local -a limit=()
  if [[ $case = cleanup_owned_enrollment_guests ]]; then
    limit=(timeout --kill-after=5s 120s)
  fi
  output=$(BRIQYARD_FIXTURE_ENROLLMENT="$enrollment_run" "${limit[@]}" cargo test \
    --locked --release -p briqyard-fleet --bin briqyard-fleet \
    "tests::enrollment_guest::$case" -- --ignored --exact) || return 1
  grep -q '^test result: ok\. 1 passed;' <<<"$output"
}

cleanup_enrollment() {
  [[ -n $enrollment_run ]] || return 0
  enrollment_case cleanup_owned_enrollment_guests || return 1
  enrollment_run=
}

qualify_enrollment() {
  [[ -z $enrollment_run ]] || return 1
  enrollment_run=$(openssl rand -hex 16) || return 1
  [[ $enrollment_run =~ ^[0-9a-f]{32}$ ]] || return 1
  local run=$enrollment_run
  enrollment_case permanent_retirement_of_an_emptied_real_guest_host || return $?
  enrollment_case withdrawn_host_enrollment_with_real_guests || return $?
  cleanup_enrollment || return 1
  enrollment_qualified="owned-v1:$run"
}
